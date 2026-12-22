//! The `ip arsonist_balance` table: which member each new connection to a
//! balanced name goes to now, and what becomes of the connections to a
//! member that has gone. The stack table says what a unit may open; this
//! one never lets anything pass that it drops.

use std::net::Ipv4Addr;

use anyhow::Result;

use crate::cmd::Cmd;
use crate::stack::TAP_PREFIX;

pub use crate::stack::network::BALANCE_TABLE;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NameRules {
    pub address: Ipv4Addr,
    /// Live members on this host, and on others.
    pub here: Vec<Ipv4Addr>,
    pub elsewhere: Vec<Ipv4Addr>,
    /// Members whose open connections go on: the live ones, and those that
    /// only fail their check or are stopping.
    pub kept: Vec<Ipv4Addr>,
    /// This host's listed members, live or not: units that may open the
    /// name themselves.
    pub own: Vec<Ipv4Addr>,
}

fn set(addresses: impl IntoIterator<Item = Ipv4Addr>) -> String {
    let list: Vec<String> = addresses.into_iter().map(|a| a.to_string()).collect();
    format!("{{ {} }}", list.join(", "))
}

impl NameRules {
    /// The members to choose among: those on this host if any is live, else
    /// the others, and never `opener` itself.
    // [spec:ars:req:network.balanced.choice+1]
    fn candidates(&self, opener: Option<Ipv4Addr>) -> Vec<Ipv4Addr> {
        let others = |list: &[Ipv4Addr]| -> Vec<Ipv4Addr> {
            let list = list.iter().filter(|a| Some(**a) != opener);
            list.copied().collect()
        };
        match others(&self.here) {
            here if here.is_empty() => others(&self.elsewhere),
            here => here,
        }
    }

    /// The rule that sends a new connection `opener` makes, or any unit if
    /// there is none, on to a member. `accept` leaves it addressed to the
    /// name, which the chain `gone` refuses.
    // [spec:ars:req:network.balanced.choice+1]
    fn choice(&self, opener: Option<Ipv4Addr>) -> String {
        let from = opener.map_or(String::new(), |a| format!("ip saddr {a} "));
        let verdict = match self.candidates(opener).as_slice() {
            [] => "accept".to_string(),
            [one] => format!("dnat to {one}"),
            several => {
                let map: Vec<String> = several
                    .iter()
                    .enumerate()
                    .map(|(i, a)| format!("{i} : {a}"))
                    .collect();
                let n = several.len();
                format!("dnat to numgen random mod {n} map {{ {} }}", map.join(", "))
            }
        };
        format!(
            "    iifname \"{TAP_PREFIX}*\" {from}ip daddr {} meta l4proto tcp {verdict}\n",
            self.address
        )
    }

    // [spec:ars:req:network.balanced.lost]
    fn lost(&self) -> String {
        format!(
            "    ct original ip daddr {} ct direction original ip daddr != {} meta l4proto tcp reject with tcp reset\n",
            self.address,
            set(std::iter::once(self.address).chain(self.kept.iter().copied()))
        )
    }
}

/// The table for `names`, replacing any earlier one in the same
/// transaction, which keeps conntrack and so the member each open
/// connection has. With no names there is no table.
///
/// The chain `gone` refuses only new connections. conntrack leaves a segment
/// outside its connection's window addressed to the name, and a reset that
/// answered it would end a connection to a live member.
///
/// The last chain spares the segments [`super::stray`] sends from
/// conntrack, which would otherwise take each for a new connection from the
/// name's address.
// [spec:ars:req:network.balanced.choice+1]
// [spec:ars:req:network.balanced.lost]
pub fn ruleset(names: &[NameRules]) -> String {
    let mut rules = format!("table ip {BALANCE_TABLE}\ndelete table ip {BALANCE_TABLE}\n");
    if names.is_empty() {
        return rules;
    }
    let choices: String = names
        .iter()
        .flat_map(|name| {
            let own = name.own.iter().map(|own| name.choice(Some(*own)));
            own.chain([name.choice(None)])
        })
        .collect();
    let lost: String = names.iter().map(NameRules::lost).collect();
    let addresses = set(names.iter().map(|name| name.address));
    rules += &format!(
        r#"table ip {BALANCE_TABLE} {{
  chain choose {{
    type nat hook prerouting priority dstnat; policy accept;
{choices}  }}
  chain gone {{
    type filter hook forward priority filter - 1; policy accept;
{lost}    iifname "{TAP_PREFIX}*" ip daddr {addresses} meta l4proto tcp ct state new reject with tcp reset
  }}
  chain stray {{
    type filter hook output priority raw; policy accept;
    ip saddr {addresses} notrack
  }}
}}
"#
    );
    rules
}

pub fn load(names: &[NameRules]) -> Result<()> {
    Cmd::new("nft")
        .args(["-f", "-"])
        .stdin(ruleset(names))
        .run()?;
    Ok(())
}
