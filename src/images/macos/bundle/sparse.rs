use std::{
    fs::File,
    io::{self, Seek, SeekFrom, Write},
};

pub(in crate::images::macos) struct Sparse {
    file: File,
    length: u64,
}

impl Sparse {
    pub fn new(file: File) -> Self {
        Self { file, length: 0 }
    }
    pub fn finish(self) -> io::Result<File> {
        self.file.set_len(self.length)?;
        Ok(self.file)
    }
}

impl Write for Sparse {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let length = self
            .length
            .checked_add(bytes.len() as u64)
            .ok_or_else(|| io::Error::other("disk length overflow"))?;
        if bytes.iter().all(|byte| *byte == 0) {
            self.file.seek(SeekFrom::Start(length))?;
        } else {
            self.file.write_all(bytes)?;
        }
        self.length = length;
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}
