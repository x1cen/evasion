use thiserror::Error;

#[derive(Error, Debug)]
pub enum Error {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("config error: {0}")]
    Config(String),

    #[error("socket error: {0}")]
    Socket(String),

    #[error("memory pool exhausted")]
    PoolExhausted,

    #[error("packet build error: {0}")]
    Packet(String),

    #[error("API error: {0}")]
    Api(String),

    #[error("operation would block")]
    WouldBlock,

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

pub type Result<T> = std::result::Result<T, Error>;
