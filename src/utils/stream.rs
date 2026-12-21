//! Support from buffered streaming of output data.

use std::{fmt, io, mem};
use std::future::Future;
use std::io::Write;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll, Waker};
use futures::stream::Stream;
use pin_project_lite::pin_project;
use tokio::task::yield_now;


//------------ WriteBuffer ---------------------------------------------------

/// A buffer to write output data into.
///
/// Typically, a value of this type is given to a future that writes out data.
/// 
/// There are two methods for writing, [`write_fmt`][Self::write_fmt]
/// for use with the `write!` macro and its friends, and
/// [`write_str`][Self::write_str] for writing strings without going through
/// the formatting machinery.
///
/// Both of these methods are sync to keep the number of await points small.
/// Instead, the async method [`flush_buf`][Self::flush_buf] is provided to
/// indicate that it might be prudent to flush the write buffer by either
/// sending or writing it towards its destination. Typically, you call (and
/// await) this method at the end of loop iterations.
/// 
/// See [`write_buffered`] and [`stream_buffered`] for where this type is
/// being used.
#[derive(Clone)]
pub struct WriteBuffer {
    buf: Arc<Mutex<Vec<u8>>>,
    frame_size: usize,
}

impl WriteBuffer {
    fn new() -> Self {
        Self {
            buf: Arc::new(Mutex::new(Vec::new())),
            frame_size: 0xFFFF,
        }
    }

    fn borrow_buf(&self) -> MutexGuard<'_, Vec<u8>> {
        self.buf.try_lock().expect("buffer is held elsewhere")
    }

    pub fn write_fmt(&mut self, args: fmt::Arguments<'_>) {
        self.borrow_buf().write_fmt(args).expect("formatting failed");
    }

    pub fn write_str(&mut self, s: &str) {
        self.borrow_buf().write_all(
            s.as_bytes()
        ).expect("writing to vec failed");
    }

    pub async fn flush_buf(&self) {
        if self.borrow_buf().len() >= self.frame_size {
            yield_now().await;
        }
    }

    fn take_frame(&self) -> Option<Vec<u8>> {
        let mut buf = self.borrow_buf();
        if buf.len() >= self.frame_size {
            Some(mem::take(&mut buf))
        }
        else {
            None
        }
    }

    fn take(&self) -> Vec<u8> {
        mem::take(&mut self.borrow_buf())
    }

    fn write_frame(
        &self, target: &mut impl io::Write
    ) -> Result<(), io::Error> {
        let mut buf = self.borrow_buf();
        if buf.len() >= self.frame_size {
            target.write_all(&buf)?;
            buf.clear();
        }
        Ok(())
    }

    fn write_all(&self, target: &mut impl io::Write) -> Result<(), io::Error> {
        let mut buf = self.borrow_buf();
        target.write_all(&buf)?;
        buf.clear();
        Ok(())
    }
}


//------------ write_buffered ------------------------------------------------

/// Write data buffered to an `io::Write`.
///
/// The function takes a closure that will be given a [`WriteBuffer`] and is
/// supposed to return a future that will produce some data. This data is
/// written to the provided `target`.
pub fn write_buffered<W, F, Fut>(
    target: &mut W, op: F
) -> Result<(), io::Error>
where
    W: io::Write,
    F: FnOnce(WriteBuffer) -> Fut,
    Fut: Future<Output = ()>
{
    let buf = WriteBuffer::new();
    let fut_buf = buf.clone();
    let mut fut = op(fut_buf);
    loop {
        let fut = unsafe { Pin::new_unchecked(&mut fut) };
        match fut.poll(&mut Context::from_waker(Waker::noop())) {
            Poll::Pending => {
                buf.write_frame(target)?;
            }
            Poll::Ready(()) => {
                buf.write_all(target)?;
                return Ok(())
            }
        }
    }
}


//------------ stream_buffered -----------------------------------------------

/// Write data as an async stream of frames.
///
/// The function takes a closure that will be given a [`WriteBuffer`] and is
/// supposed to return a future that will produce some data. It returns an
/// async stream that will produce a sequence of `Vec<u8>`s that contain the
/// written data and can, for instance, be used in a hyper body.
pub fn stream_buffered<F, Fut>(
    op: F
) -> impl Stream<Item = Vec<u8>>
where
    F: FnOnce(WriteBuffer) -> Fut + Send + Sync,
    Fut: Future<Output = ()> + Send + Sync,
{
    let buf = WriteBuffer::new();
    let fut_buf = buf.clone();
    let future = Some(async move { op(fut_buf).await });
    StreamWriteBuffer { buf, future }
}


//------------ StreamBuffered ------------------------------------------------

pin_project! {
    /// The stream for [`stream_buffered`].
    struct StreamWriteBuffer<Fut> {
        buf: WriteBuffer,

        #[pin]
        future: Option<Fut>
    }
}

impl<Fut> Stream for StreamWriteBuffer<Fut>
where Fut: Future<Output = ()> {
    type Item = Vec<u8>;

    fn poll_next(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Self::Item>> {
        let mut this = self.project();
        let res = match this.future.as_mut().as_pin_mut() {
            Some(future) => future.poll(cx),
            None => return Poll::Ready(None),
        };

        let res = match res {
            Poll::Pending => {
                if let Some(buf) = this.buf.take_frame() {
                    return Poll::Ready(Some(buf))
                }
                else {
                    return Poll::Pending
                }
            }
            Poll::Ready(()) => Poll::Ready(Some(this.buf.take())),
        };
        this.future.set(None);
        res
    }
}

