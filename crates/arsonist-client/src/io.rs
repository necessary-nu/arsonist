//! Where a run's standard streams come from and go to.

use std::sync::mpsc::Receiver;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StdinInput {
    Data(Vec<u8>),
    Eof,
}

pub type OutputSink = Box<dyn FnMut(&[u8]) + Send>;

pub struct RunIo {
    pub stdin: Option<Receiver<StdinInput>>,
    pub on_stdout: OutputSink,
    pub on_stderr: OutputSink,
}

impl RunIo {
    pub fn discard() -> Self {
        Self {
            stdin: None,
            on_stdout: Box::new(|_| {}),
            on_stderr: Box::new(|_| {}),
        }
    }
}
