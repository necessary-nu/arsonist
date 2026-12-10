//! Turns the client's result lines into Markdown tables: median and range
//! over repetitions, per scenario, test and configuration.

use std::collections::BTreeMap;

use anyhow::Result;
use serde_json::Value;

#[derive(clap::Args, Debug)]
pub struct Args {
    /// Result files, one JSON object per line.
    pub files: Vec<String>,
    /// The configuration the others are compared with.
    #[arg(long, default_value = "wg")]
    pub baseline: String,
}

#[derive(Default)]
struct Cell {
    goodput: Vec<f64>,
    loss: Vec<f64>,
    retrans: Vec<f64>,
    carriage_a: Vec<f64>,
    carriage_b: Vec<f64>,
    kernel: Vec<f64>,
    load: Vec<f64>,
    total: Vec<f64>,
    pressure: Vec<f64>,
}

fn median(v: &[f64]) -> f64 {
    if v.is_empty() {
        return f64::NAN;
    }
    let mut s = v.to_vec();
    s.sort_by(f64::total_cmp);
    let n = s.len();
    if n % 2 == 1 {
        s[n / 2]
    } else {
        (s[n / 2 - 1] + s[n / 2]) / 2.0
    }
}

fn range(v: &[f64]) -> (f64, f64) {
    let lo = v.iter().copied().fold(f64::INFINITY, f64::min);
    let hi = v.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    (lo, hi)
}

fn cores(d: &Value, name: &str) -> f64 {
    d["cpu"][name]["cores"].as_f64().unwrap_or(0.0)
}

const SCENARIOS: [&str; 3] = ["lan", "lan9000", "wan"];

fn order(list: &[&str], s: &str) -> usize {
    list.iter().position(|x| *x == s).unwrap_or(list.len())
}

fn config_order(c: &str) -> (usize, String) {
    let rank = match c {
        "plain" => 0,
        "wg" => 1,
        "iroh-permissive" => 2,
        "iroh-default" => 3,
        "iroh-bbr3" => 4,
        _ => 5,
    };
    (rank, c.to_string())
}

pub fn run(args: Args) -> Result<()> {
    let mut text = String::new();
    for f in &args.files {
        text += &std::fs::read_to_string(f)?;
        text.push('\n');
    }
    print!("{}", render(&text, &args.baseline));
    Ok(())
}

/// The tables for result lines `text`, compared with `baseline`.
fn render(text: &str, baseline: &str) -> String {
    // scenario -> test -> config -> cell
    let mut cells: BTreeMap<String, BTreeMap<String, BTreeMap<String, Cell>>> = BTreeMap::new();
    {
        for line in text.lines() {
            let Ok(d) = serde_json::from_str::<Value>(line) else {
                continue;
            };
            let l = &d["labels"];
            let (Some(scen), Some(test), Some(cfg)) = (
                l["scenario"].as_str(),
                l["test"].as_str(),
                l["config"].as_str(),
            ) else {
                continue;
            };
            if l["rep"].as_str() == Some("profile") {
                continue;
            }
            let c = cells
                .entry(scen.into())
                .or_default()
                .entry(test.into())
                .or_default()
                .entry(cfg.into())
                .or_default();
            c.goodput
                .push(d["goodput_bps"].as_f64().unwrap_or(0.0) / 1e6);
            if let Some(x) = d["udp_loss_pct"].as_f64() {
                c.loss.push(x);
            }
            if let Some(x) = d["retrans"].as_f64() {
                c.retrans.push(x);
            }
            let (a, b) = (cores(&d, "carriage-a"), cores(&d, "carriage-b"));
            let kernel: f64 = d["kernel_threads"]
                .as_object()
                .map_or(0.0, |m| m.values().filter_map(Value::as_f64).sum());
            let load = cores(&d, "load-client") + cores(&d, "server");
            c.carriage_a.push(a);
            c.carriage_b.push(b);
            c.kernel.push(kernel);
            c.load.push(load);
            c.total.push(a + b + kernel + load);
            if let Some(p) = d["cpu_pressure_avg10"].as_f64() {
                c.pressure.push(p);
            }
        }
    }

    let mut out = String::new();
    let mut scens: Vec<_> = cells.keys().cloned().collect();
    scens.sort_by_key(|s| (order(&SCENARIOS, s), s.clone()));
    for scen in scens {
        out += &format!("### {scen}\n\n");
        let tests = &cells[&scen];
        let mut names: Vec<_> = tests.keys().cloned().collect();
        names.sort_by_key(|t| (t.starts_with("udp"), t.clone()));
        out += &format!(
            "| test | configuration | n | goodput, Mbit/s: median (min–max) | vs {baseline} | UDP loss % | TCP retrans | CPU cores: carriage A / B | kernel threads | load gen. | total | cores per Gbit/s | CPU pressure % |\n"
        );
        out += "|---|---|---|---|---|---|---|---|---|---|---|---|---|\n";
        for t in names {
            let cfgs = &tests[&t];
            let base = cfgs.get(baseline).map(|c| median(&c.goodput));
            let mut keys: Vec<_> = cfgs.keys().cloned().collect();
            keys.sort_by_key(|c| config_order(c));
            for cfg in keys {
                let c = &cfgs[&cfg];
                let m = median(&c.goodput);
                let (lo, hi) = range(&c.goodput);
                let vs = match base {
                    Some(b) if b > 0.0 => format!("{:.0}%", 100.0 * m / b),
                    _ => "–".into(),
                };
                let loss = if c.loss.is_empty() {
                    "–".into()
                } else {
                    let (l, h) = range(&c.loss);
                    format!("{:.2} ({:.2}–{:.2})", median(&c.loss), l, h)
                };
                let retrans = if c.retrans.is_empty() {
                    "–".into()
                } else {
                    format!("{:.0}", median(&c.retrans))
                };
                let carriage = if cfg.starts_with("iroh") {
                    format!(
                        "{:.2} / {:.2}",
                        median(&c.carriage_a),
                        median(&c.carriage_b)
                    )
                } else {
                    "–".into()
                };
                let total = median(&c.total);
                let per_gbit = if m > 0.0 {
                    format!("{:.2}", total / (m / 1000.0))
                } else {
                    "–".into()
                };
                out += &format!(
                    "| {t} | {cfg} | {} | {:.0} ({:.0}–{:.0}) | {vs} | {loss} | {retrans} | {carriage} | {:.2} | {:.2} | {:.2} | {per_gbit} | {:.0} |\n",
                    c.goodput.len(),
                    m,
                    lo,
                    hi,
                    median(&c.kernel),
                    median(&c.load),
                    total,
                    median(&c.pressure),
                );
            }
        }
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line(scen: &str, cfg: &str, rep: &str, test: &str, mbit: f64, extra: &str) -> String {
        format!(
            r#"{{"labels":{{"scenario":"{scen}","config":"{cfg}","rep":"{rep}","test":"{test}"}},"goodput_bps":{},"cpu":{{"carriage-a":{{"cores":1.0}},"carriage-b":{{"cores":0.5}},"load-client":{{"cores":0.25}}}},"kernel_threads":{{"kworker":0.25}},"cpu_pressure_avg10":2.0{extra}}}"#,
            mbit * 1e6
        )
    }

    #[test]
    fn medians_and_ranges() {
        assert_eq!(median(&[3.0, 1.0, 2.0]), 2.0);
        assert_eq!(median(&[4.0, 1.0, 2.0, 3.0]), 2.5);
        assert!(median(&[]).is_nan());
        assert_eq!(range(&[3.0, 1.0, 2.0]), (1.0, 3.0));
    }

    #[test]
    fn configurations_and_scenarios_keep_their_order() {
        let mut c = vec![
            "iroh-permissive-patched",
            "wg",
            "iroh-default",
            "plain",
            "iroh-permissive",
        ];
        c.sort_by_key(|x| config_order(x));
        assert_eq!(
            c,
            [
                "plain",
                "wg",
                "iroh-permissive",
                "iroh-default",
                "iroh-permissive-patched"
            ]
        );
        assert!(order(&SCENARIOS, "lan") < order(&SCENARIOS, "wan"));
        assert_eq!(order(&SCENARIOS, "other"), SCENARIOS.len());
    }

    #[test]
    fn tables_compare_medians_with_the_baseline() {
        let mut text = String::new();
        for (rep, wg, iroh) in [("1", 100.0, 150.0), ("2", 300.0, 90.0), ("3", 200.0, 120.0)] {
            text += &line("lan", "wg", rep, "tcp1", wg, "");
            text.push('\n');
            text += &line(
                "lan",
                "iroh-permissive",
                rep,
                "tcp1",
                iroh,
                r#","retrans":4"#,
            );
            text.push('\n');
        }
        text += &line("lan", "iroh-permissive", "profile", "tcp1", 9999.0, "");
        text += "\nnot json\n";
        let t = render(&text, "wg");
        let row = |cfg: &str| {
            t.lines()
                .find(|l| l.starts_with(&format!("| tcp1 | {cfg} |")))
                .unwrap()
                .to_string()
        };
        assert!(t.starts_with("### lan\n"));
        // The profiled repetition is left out: three each.
        assert!(
            row("wg").contains("| 3 | 200 (100–300) | 100% |"),
            "{}",
            row("wg")
        );
        assert!(
            row("iroh-permissive").contains("| 3 | 120 (90–150) | 60% |"),
            "{}",
            row("iroh-permissive")
        );
        assert!(
            row("iroh-permissive").contains("| 1.00 / 0.50 | 0.25 | 0.25 | 2.00 | 16.67 | 2 |")
        );
        assert!(row("wg").contains("| – | 0.25 | 0.25 | 2.00 |"));
        assert!(row("iroh-permissive").contains("| 4 |"));
    }

    #[test]
    fn zero_goodput_has_no_cost_per_gbit() {
        let t = render(
            &line(
                "wan",
                "iroh-permissive",
                "1",
                "udp",
                0.0,
                r#","udp_loss_pct":100.0"#,
            ),
            "wg",
        );
        let row = t.lines().find(|l| l.starts_with("| udp |")).unwrap();
        assert!(row.contains("| – | 100.00 (100.00–100.00) |"), "{row}");
        assert!(row.contains("| 2.00 | – | 2 |"), "{row}");
    }
}
