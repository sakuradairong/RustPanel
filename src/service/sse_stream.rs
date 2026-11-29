//! Bounded SSE transport shared by monitor and Jobs. Overflow closes immediately;
//! Jobs clients recover from durable sequence ids with a newly issued ticket.
use crate::limits::{self, Runtime, SsePermit};
use actix_web::{body::BodyStream, web::Bytes, HttpResponse};
use futures_util::Stream;
use std::{
    future::Future,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};
use tokio::sync::{mpsc, oneshot};

enum Termination {
    Overflow,
    Revoked,
}

pub struct Sender {
    tx: mpsc::Sender<Bytes>,
    overflow: Option<oneshot::Sender<Termination>>,
    runtime: Arc<Runtime>,
    permit: Arc<SsePermit>,
}
impl Sender {
    /// Close immediately and discard queued data once revocation is observed.
    pub fn revoke(&mut self) {
        if let Some(signal) = self.overflow.take() {
            let _ = signal.send(Termination::Revoked);
        }
    }
    pub fn send(&mut self, value: impl Into<Bytes>) -> bool {
        match self.tx.try_send(value.into()) {
            Ok(()) => true,
            Err(mpsc::error::TrySendError::Full(_)) => {
                limits::increment(&self.runtime.metrics.sse_dropped_total);
                if let Some(signal) = self.overflow.take() {
                    let _ = signal.send(Termination::Overflow);
                }
                false
            }
            Err(mpsc::error::TrySendError::Closed(_)) => false,
        }
    }
    /// Keep admission until an already started blocking read/refresh actually exits.
    pub fn work_guard(&self) -> Arc<SsePermit> {
        self.permit.clone()
    }
    pub fn is_closed(&self) -> bool {
        self.tx.is_closed()
    }
}
struct Channel {
    rx: mpsc::Receiver<Bytes>,
    overflow: oneshot::Receiver<Termination>,
    overflow_closed: bool,
    ended: bool,
    task: tokio::task::AbortHandle,
    permit: Option<Arc<SsePermit>>,
}
impl Stream for Channel {
    type Item = Result<Bytes, actix_web::Error>;
    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if self.ended {
            return Poll::Ready(None);
        }
        if !self.overflow_closed {
            match Pin::new(&mut self.overflow).poll(cx) {
                Poll::Ready(Ok(reason)) => {
                    self.rx.close();
                    while self.rx.try_recv().is_ok() {}
                    self.permit.take();
                    self.ended = true;
                    return Poll::Ready(match reason {
                        Termination::Revoked => {
                            Some(Ok(Bytes::from_static(b"event: revoked\ndata: {}\n\n")))
                        }
                        Termination::Overflow => None,
                    });
                }
                Poll::Ready(Err(_)) => self.overflow_closed = true,
                Poll::Pending => (),
            }
        }
        let next = self.rx.poll_recv(cx);
        if next.is_ready() && matches!(next, Poll::Ready(None)) {
            self.permit.take();
        }
        next.map(|v| v.map(Ok))
    }
}
impl Drop for Channel {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub fn response<F, Fut>(runtime: Arc<Runtime>, permit: SsePermit, producer: F) -> HttpResponse
where
    F: FnOnce(Sender) -> Fut,
    Fut: Future<Output = ()> + Send + 'static,
{
    let (tx, rx) = mpsc::channel(runtime.quotas.sse_buffer_events);
    let (overflow, signal) = oneshot::channel();
    let permit = Arc::new(permit);
    let future = producer(Sender {
        tx,
        overflow: Some(overflow),
        runtime,
        permit: permit.clone(),
    });
    let task = tokio::spawn(future);
    HttpResponse::Ok()
        .insert_header(("Content-Type", "text/event-stream"))
        .insert_header(("Cache-Control", "no-cache, no-store"))
        .insert_header(("X-Accel-Buffering", "no"))
        .insert_header(("Content-Encoding", "identity"))
        .body(BodyStream::new(Channel {
            rx,
            overflow: signal,
            overflow_closed: false,
            ended: false,
            task: task.abort_handle(),
            permit: Some(permit),
        }))
}
