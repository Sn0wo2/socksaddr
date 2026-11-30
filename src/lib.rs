use std::borrow::Cow;
use std::fmt;
use std::net::SocketAddr;

mod utils;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[allow(clippy::exhaustive_enums)]
pub enum ParseError {
    #[error("truncated address")]
    Truncated,
    #[error("{0}")]
    Invalid(&'static str),
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(clippy::exhaustive_enums)]
pub enum SocksAddr {
    Ip(SocketAddr),
    Domain(String, u16),
}

impl SocksAddr {
    pub fn parse_socks(buf: &[u8]) -> Result<(Self, usize), ParseError> {
        Self::parse(buf, true)
    }

    pub fn parse_xray(buf: &[u8]) -> Result<(Self, usize), ParseError> {
        Self::parse(buf, false)
    }

    pub fn host(&self) -> Cow<'_, str> {
        match self {
            Self::Ip(addr) => Cow::Owned(addr.ip().to_string()),
            Self::Domain(domain, _) => Cow::Borrowed(domain),
        }
    }

    pub const fn port(&self) -> u16 {
        match self {
            Self::Ip(addr) => addr.port(),
            Self::Domain(_, port) => *port,
        }
    }

    pub fn is_routable(&self) -> bool {
        self.port() != 0
            && match self {
                Self::Ip(_) => true,
                Self::Domain(host, _) => {
                    hostname_validator::is_valid(host.strip_suffix('.').unwrap_or(host))
                }
            }
    }

    fn parse(buf: &[u8], socks: bool) -> Result<(Self, usize), ParseError> {
        let mut rest = buf;
        let xray_port = (!socks).then(|| utils::take(&mut rest)).transpose()?;
        let port = |rest: &mut &[u8]| {
            xray_port
                .map_or_else(|| utils::take(rest), Ok)
                .map(u16::from_be_bytes)
        };
        let addr = match (socks, utils::take(&mut rest)?) {
            (_, [1]) => Self::Ip(SocketAddr::new(
                utils::take::<4>(&mut rest)?.into(),
                port(&mut rest)?,
            )),
            (true, [3]) | (false, [2]) => {
                let [len] = utils::take(&mut rest)?;
                Self::Domain(
                    str::from_utf8(
                        rest.split_off(..usize::from(len))
                            .ok_or(ParseError::Truncated)?,
                    )
                    .map_err(|_| ParseError::Invalid("invalid domain encoding"))?
                    .to_owned(),
                    port(&mut rest)?,
                )
            }
            (true, [4]) | (false, [3]) => Self::Ip(SocketAddr::new(
                utils::take::<16>(&mut rest)?.into(),
                port(&mut rest)?,
            )),
            _ => return Err(ParseError::Invalid("invalid address family")),
        };
        Ok((addr, buf.len() - rest.len()))
    }
}

impl fmt::Display for SocksAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ip(addr) => write!(f, "{addr}"),
            Self::Domain(host, port) => write!(f, "{host}:{port}"),
        }
    }
}
