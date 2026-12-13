use thiserror::Error;

#[derive(Error, Debug)]
pub enum Error {
    #[error("config error: {0}")]
    Config(String),

    #[error("socket error: {0}")]
    Socket(String),

    #[error("socket {op} error: {source}")]
    SocketIo {
        op: &'static str,
        #[source]
        source: std::io::Error,
    },

    #[error("API error: {0}")]
    Api(String),

    #[error("operation would block")]
    WouldBlock,
}

impl Error {
    pub fn socket_io(op: &'static str, source: std::io::Error) -> Self {
        Self::SocketIo { op, source }
    }

    pub fn raw_os_error(&self) -> Option<i32> {
        match self {
            Self::SocketIo { source, .. } => source.raw_os_error(),
            Self::WouldBlock => Some(libc::EAGAIN),
            _ => None,
        }
    }
}

pub type Result<T> = std::result::Result<T, Error>;
