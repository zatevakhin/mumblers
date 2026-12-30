//! One bounded FIFO for both recordings. A full queue invalidates the run;
//! never wait for disk on the source timer's executor.
use std::io::{self, Write};
use std::sync::mpsc::{sync_channel, SyncSender, TrySendError};
use std::thread::{self, JoinHandle};

pub enum Pcm {
    Chunk(Vec<i16>),
    Window(Vec<i16>),
}

pub struct Recorder {
    tx: Option<SyncSender<Pcm>>,
    worker: Option<JoinHandle<io::Result<[usize; 2]>>>,
    submitted: [usize; 2],
}

impl Recorder {
    pub fn start<W: Write + Send + 'static>(mut files: [W; 2], capacity: usize) -> Self {
        let (tx, rx) = sync_channel(capacity);
        let worker = thread::spawn(move || {
            let mut written = [0; 2];
            let mut bytes = Vec::new();
            for msg in rx {
                let (index, pcm) = match msg {
                    Pcm::Chunk(v) => (0, v),
                    Pcm::Window(v) => (1, v),
                };
                bytes.clear();
                bytes.extend(pcm.iter().flat_map(|x| x.to_le_bytes()));
                files[index].write_all(&bytes)?;
                written[index] += pcm.len();
            }
            for file in &mut files {
                file.flush()?;
            }
            Ok(written)
        });
        Self {
            tx: Some(tx),
            worker: Some(worker),
            submitted: [0; 2],
        }
    }

    pub fn submit(&mut self, msg: Pcm) -> io::Result<()> {
        let (index, n) = match &msg {
            Pcm::Chunk(v) => (0, v.len()),
            Pcm::Window(v) => (1, v.len()),
        };
        self.submitted[index] += n;
        self.tx
            .as_ref()
            .unwrap()
            .try_send(msg)
            .map_err(|e| match e {
                TrySendError::Full(_) => {
                    io::Error::new(io::ErrorKind::WouldBlock, "PCM evidence queue overflow")
                }
                TrySendError::Disconnected(_) => {
                    io::Error::new(io::ErrorKind::BrokenPipe, "PCM evidence worker stopped")
                }
            })
    }

    pub fn finish(mut self) -> io::Result<()> {
        self.drain()
    }

    fn drain(&mut self) -> io::Result<()> {
        self.tx.take();
        let Some(worker) = self.worker.take() else {
            return Ok(());
        };
        let written = worker
            .join()
            .map_err(|_| io::Error::other("PCM writer panicked"))??;
        if written != self.submitted {
            return Err(io::Error::other(format!(
                "missing PCM evidence: submitted {:?}, written {written:?}",
                self.submitted
            )));
        }
        eprintln!(
            "PCM drained chunks_samples={} window_samples={} dropped=0",
            written[0], written[1]
        );
        Ok(())
    }
}

impl Drop for Recorder {
    fn drop(&mut self) {
        if let Err(err) = self.drain() {
            if thread::panicking() {
                eprintln!("FAIL PCM drain: {err}");
            } else {
                panic!("PCM drain: {err}");
            }
        }
    }
}

#[test]
fn exact_bytes_and_final_partial_window() {
    #[derive(Default, Clone)]
    struct Buffer(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
    impl Write for Buffer {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().write(bytes)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let readers = [Buffer::default(), Buffer::default()];
    let mut writer = Recorder::start(readers.clone(), 4);
    writer.submit(Pcm::Chunk(vec![-1, 0x1234])).unwrap();
    writer.submit(Pcm::Window(vec![0, 1])).unwrap();
    writer.submit(Pcm::Chunk(vec![i16::MIN])).unwrap();
    writer.submit(Pcm::Window(vec![-2])).unwrap();
    writer.finish().unwrap();
    for (file, expected) in readers
        .iter()
        .zip([[255, 255, 52, 18, 0, 128], [0, 0, 1, 0, 254, 255]])
    {
        assert_eq!(*file.0.lock().unwrap(), expected);
    }
}

#[test]
fn reports_write_failure() {
    let mut writer = Recorder::start([&mut [][..], &mut [][..]], 2);
    writer.submit(Pcm::Chunk(vec![1])).unwrap();
    assert_eq!(
        writer.finish().unwrap_err().kind(),
        io::ErrorKind::WriteZero
    );
}

#[test]
fn overflow_is_fatal_even_if_submission_error_is_ignored() {
    let (release, wait) = sync_channel(1);
    struct Slow(std::sync::mpsc::Receiver<()>);
    impl Write for Slow {
        fn write(&mut self, b: &[u8]) -> io::Result<usize> {
            let _ = self.0.recv();
            Ok(b.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let mut writer = Recorder::start([Slow(wait), Slow(sync_channel(1).1)], 1);
    writer.submit(Pcm::Chunk(vec![1])).unwrap();
    let failed = (0..2)
        .find_map(|_| writer.submit(Pcm::Chunk(vec![2])).err())
        .unwrap();
    drop(release);
    assert_eq!(failed.kind(), io::ErrorKind::WouldBlock);
    assert!(writer.finish().is_err());
}
