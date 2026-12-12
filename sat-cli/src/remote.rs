//! `-rpcurl` and the bearer token: reaching a JSON-RPC endpoint that is not a
//! node's own listener, such as a gateway's `POST /rpc` behind HTTPS that
//! takes `Authorization: Bearer <token>` (satd's `-authfile` /
//! `-rpcauthbearer` layer, or anything that speaks it).
//!
//! Both are additive: with neither `-rpcurl`, `-rpcbearerfile` nor
//! [`BEARER_ENV`] set, `sat-cli` connects and authenticates exactly as
//! `bitcoin-cli` does.

use std::path::Path;

use zeroize::Zeroizing;

/// The environment variable a bearer token may come from when
/// `-rpcbearerfile` is not given. An environment is private to the user
/// running the process (unlike its command line, which `ps` shows to
/// everyone), so a token may live there; a plain command-line value is
/// deliberately not offered.
pub const BEARER_ENV: &str = "SATD_RPCBEARER";

/// A parsed `-rpcurl`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RpcUrl {
    /// The URL requests are sent to, as normalized by the URL parser.
    pub url: String,
    /// `https://`: TLS is on, and `-rpccacert` / `-rpcclientcert` apply.
    pub https: bool,
    /// The host, for error messages.
    pub host: String,
    /// The port, explicit or the scheme's default (80 / 443).
    pub port: u16,
}

/// Parse `-rpcurl=<url>`: `http://` or `https://`, a host, an optional port
/// (else 80 or 443) and an optional path (else `/`). Credentials in the URL
/// and fragments are refused: the first would put a secret on the command
/// line, the second is never sent.
pub fn parse_rpc_url(s: &str) -> Result<RpcUrl, String> {
    let url = reqwest::Url::parse(s).map_err(|e| format!("invalid -rpcurl \"{s}\": {e}"))?;
    let https = match url.scheme() {
        "https" => true,
        "http" => false,
        other => {
            return Err(format!(
                "invalid -rpcurl \"{s}\": scheme must be http or https, not {other}"
            ));
        }
    };
    if !url.username().is_empty() || url.password().is_some() {
        return Err(format!(
            "invalid -rpcurl \"{s}\": credentials in the URL are not accepted (they would \
             show in the process list); use -rpcbearerfile, the cookie or -rpcuser/-rpcpassword"
        ));
    }
    if url.fragment().is_some() {
        return Err(format!(
            "invalid -rpcurl \"{s}\": a #fragment is not sent to the server"
        ));
    }
    let host = match url.host_str() {
        Some(h) if !h.is_empty() => h.to_string(),
        _ => return Err(format!("invalid -rpcurl \"{s}\": no host")),
    };
    let port = url
        .port_or_known_default()
        .ok_or_else(|| format!("invalid -rpcurl \"{s}\": no port"))?;
    Ok(RpcUrl {
        url: url.to_string(),
        https,
        host,
        port,
    })
}

/// The command-line options that `-rpcurl` replaces. Config-file
/// `rpcconnect` / `rpcport` are not conflicts: `-rpcurl` overrides them, as
/// any command-line value overrides the file.
#[derive(Debug, Default, Clone, Copy)]
pub struct EndpointFlags {
    pub rpcconnect: bool,
    pub rpcport: bool,
    pub rpctls: bool,
}

/// Refuse `-rpcurl` together with an option that also says where to
/// connect, and TLS material with an `http://` URL.
pub fn check_url_conflicts(
    url: &RpcUrl,
    flags: EndpointFlags,
    tls_material: bool,
) -> Result<(), String> {
    for (set, name) in [
        (flags.rpcconnect, "-rpcconnect"),
        (flags.rpcport, "-rpcport"),
        (flags.rpctls, "-rpctls"),
    ] {
        if set {
            return Err(format!(
                "-rpcurl cannot be combined with {name}: the URL already gives the scheme, \
                 host, port and path"
            ));
        }
    }
    if !url.https && tls_material {
        return Err(
            "-rpccacert / -rpcclientcert have no effect with an http:// -rpcurl; \
             use an https:// URL"
                .to_string(),
        );
    }
    Ok(())
}

/// The command-line credential options a bearer token from
/// `-rpcbearerfile` cannot be combined with.
#[derive(Debug, Default, Clone, Copy)]
pub struct CredentialFlags {
    pub rpcuser: bool,
    pub rpcpassword: bool,
    pub rpccookiefile: bool,
    pub stdinrpcpass: bool,
}

impl CredentialFlags {
    fn first(self) -> Option<&'static str> {
        [
            (self.rpcuser, "-rpcuser"),
            (self.rpcpassword, "-rpcpassword"),
            (self.rpccookiefile, "-rpccookiefile"),
            (self.stdinrpcpass, "-stdinrpcpass"),
        ]
        .into_iter()
        .find_map(|(set, name)| set.then_some(name))
    }
}

/// Where the bearer token came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BearerSource {
    File,
    Env,
}

/// Decide whether a bearer token is used, and read it.
///
/// - `-rpcbearerfile` always wins, and is refused together with a
///   command-line credential option (which one would be sent is not
///   something to guess).
/// - Otherwise a non-empty [`BEARER_ENV`] is used, unless the command line
///   names a credential: an explicit option beats an ambient variable.
/// - Credentials from the config file and the cookie yield to a token.
pub fn resolve_bearer(
    file: Option<&Path>,
    env: Option<std::ffi::OsString>,
    creds: CredentialFlags,
) -> Result<Option<(Zeroizing<String>, BearerSource)>, String> {
    if let Some(path) = file {
        if let Some(name) = creds.first() {
            return Err(format!(
                "-rpcbearerfile cannot be combined with {name}: choose one credential"
            ));
        }
        return read_bearer_file(path).map(|t| Some((t, BearerSource::File)));
    }
    // The variable is looked at only when it would be used: a value that
    // loses to the command line cannot stop the command, whatever it holds.
    let Some(raw) = env else {
        return Ok(None);
    };
    if raw.is_empty() || creds.first().is_some() {
        return Ok(None);
    }
    let Some(value) = bearer_env(Some(raw))?.map(Zeroizing::new) else {
        return Ok(None);
    };
    check_token(&value, BEARER_ENV)?;
    Ok(Some((value, BearerSource::Env)))
}

/// The value of [`BEARER_ENV`]. A value that is not UTF-8 is refused by
/// name rather than treated as unset, which would quietly fall back to the
/// cookie or a password.
pub fn bearer_env(value: Option<std::ffi::OsString>) -> Result<Option<String>, String> {
    value
        .map(|v| {
            v.into_string().map_err(|_| {
                format!("{BEARER_ENV} must hold a single token of visible ASCII characters")
            })
        })
        .transpose()
}

/// Read a token file: the token, optionally followed by a line ending.
pub fn read_bearer_file(path: &Path) -> Result<Zeroizing<String>, String> {
    let raw = Zeroizing::new(
        std::fs::read_to_string(path)
            .map_err(|e| format!("cannot read -rpcbearerfile {}: {e}", path.display()))?,
    );
    let token = Zeroizing::new(
        raw.strip_suffix('\n')
            .map(|t| t.strip_suffix('\r').unwrap_or(t))
            .unwrap_or(&raw)
            .to_string(),
    );
    let what = format!("-rpcbearerfile {}", path.display());
    check_token(&token, &what)?;
    Ok(token)
}

/// A token is one non-empty run of visible ASCII: anything else would
/// either break the `Authorization` header or mean the file holds something
/// other than a token.
fn check_token(token: &str, what: &str) -> Result<(), String> {
    if token.is_empty() {
        return Err(format!("{what} is empty"));
    }
    if !token.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(format!(
            "{what} must hold a single token of visible ASCII characters \
             (no spaces, tabs or extra lines)"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_https_url_with_a_path_keeps_the_path_and_defaults_the_port() {
        let u = parse_rpc_url("https://node.example/rpc").unwrap();
        assert_eq!(u.url, "https://node.example/rpc");
        assert!(u.https);
        assert_eq!(u.host, "node.example");
        assert_eq!(u.port, 443);
    }

    #[test]
    fn an_explicit_port_and_a_deeper_path_are_kept() {
        let u = parse_rpc_url("http://127.0.0.1:8332/api/v1/rpc").unwrap();
        assert_eq!(u.url, "http://127.0.0.1:8332/api/v1/rpc");
        assert!(!u.https);
        assert_eq!(u.port, 8332);
        assert_eq!(parse_rpc_url("http://node.example").unwrap().port, 80);
        assert_eq!(
            parse_rpc_url("http://node.example").unwrap().url,
            "http://node.example/"
        );
    }

    #[test]
    fn an_ipv6_host_parses() {
        let u = parse_rpc_url("https://[::1]:8443/rpc").unwrap();
        assert_eq!(u.host, "[::1]");
        assert_eq!(u.port, 8443);
        assert_eq!(u.url, "https://[::1]:8443/rpc");
    }

    #[test]
    fn bad_urls_are_refused() {
        for (url, why) in [
            ("node.example/rpc", "invalid -rpcurl"),
            ("ftp://node.example/rpc", "scheme must be http or https"),
            ("https://user:pw@node.example/rpc", "credentials in the URL"),
            ("https://user@node.example/rpc", "credentials in the URL"),
            ("https://node.example/rpc#x", "fragment"),
            ("https://node.example:99999/rpc", "invalid -rpcurl"),
        ] {
            let err = parse_rpc_url(url).unwrap_err();
            assert!(err.contains(why), "{url}: {err}");
        }
    }

    #[test]
    fn rpcurl_conflicts_with_options_that_say_where_to_connect() {
        let u = parse_rpc_url("https://node.example/rpc").unwrap();
        assert!(check_url_conflicts(&u, EndpointFlags::default(), true).is_ok());
        for (flags, name) in [
            (
                EndpointFlags {
                    rpcconnect: true,
                    ..Default::default()
                },
                "-rpcconnect",
            ),
            (
                EndpointFlags {
                    rpcport: true,
                    ..Default::default()
                },
                "-rpcport",
            ),
            (
                EndpointFlags {
                    rpctls: true,
                    ..Default::default()
                },
                "-rpctls",
            ),
        ] {
            let err = check_url_conflicts(&u, flags, false).unwrap_err();
            assert!(err.contains(name), "{err}");
        }
    }

    #[test]
    fn tls_material_with_an_http_url_is_refused() {
        let u = parse_rpc_url("http://node.example/rpc").unwrap();
        assert!(check_url_conflicts(&u, EndpointFlags::default(), false).is_ok());
        let err = check_url_conflicts(&u, EndpointFlags::default(), true).unwrap_err();
        assert!(err.contains("https://"), "{err}");
    }

    fn token_file(name: &str, body: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("satcli-bearer-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(name);
        std::fs::write(&path, body).unwrap();
        path
    }

    #[test]
    fn a_token_file_is_read_without_its_line_ending() {
        let path = token_file("ok", "s3cr3t-T0ken_abc\r\n");
        assert_eq!(
            read_bearer_file(&path).unwrap().as_str(),
            "s3cr3t-T0ken_abc"
        );
    }

    #[test]
    fn a_token_file_that_is_not_one_token_is_refused() {
        for (name, body) in [
            ("empty", ""),
            ("blank", "\n"),
            ("space", "abc def\n"),
            ("lines", "abc\ndef\n"),
            ("tab", "\tabc"),
            ("trailing blank lines", "abc\n\n"),
            ("trailing crlf twice", "abc\r\n\r\n"),
        ] {
            let path = token_file(name, body);
            assert!(read_bearer_file(&path).is_err(), "{name}");
        }
        assert!(read_bearer_file(Path::new("/nonexistent/satcli/token")).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn a_non_utf8_environment_value_is_refused() {
        use std::os::unix::ffi::OsStringExt;
        assert_eq!(bearer_env(None).unwrap(), None);
        assert_eq!(
            bearer_env(Some("tok".into())).unwrap().as_deref(),
            Some("tok")
        );
        let err = bearer_env(Some(std::ffi::OsString::from_vec(vec![b't', 0xff]))).unwrap_err();
        assert!(err.contains(BEARER_ENV), "{err}");
        // Refused when it would be used, ignored when it would lose.
        let bad = || Some(std::ffi::OsString::from_vec(vec![b't', 0xff]));
        assert!(resolve_bearer(None, bad(), CredentialFlags::default()).is_err());
        let creds = CredentialFlags {
            rpcuser: true,
            ..Default::default()
        };
        assert!(resolve_bearer(None, bad(), creds).unwrap().is_none());
        let path = token_file("beats-bad-env", "from-file\n");
        let (token, _) = resolve_bearer(Some(&path), bad(), CredentialFlags::default())
            .unwrap()
            .unwrap();
        assert_eq!(token.as_str(), "from-file");
    }

    #[test]
    fn the_file_beats_the_environment() {
        let path = token_file("file", "from-file\n");
        let (token, source) = resolve_bearer(
            Some(&path),
            Some("from-env".into()),
            CredentialFlags::default(),
        )
        .unwrap()
        .unwrap();
        assert_eq!(token.as_str(), "from-file");
        assert_eq!(source, BearerSource::File);
    }

    #[test]
    fn the_file_is_refused_with_a_command_line_credential() {
        let path = token_file("conflict", "t\n");
        for (creds, name) in [
            (
                CredentialFlags {
                    rpcuser: true,
                    ..Default::default()
                },
                "-rpcuser",
            ),
            (
                CredentialFlags {
                    rpcpassword: true,
                    ..Default::default()
                },
                "-rpcpassword",
            ),
            (
                CredentialFlags {
                    rpccookiefile: true,
                    ..Default::default()
                },
                "-rpccookiefile",
            ),
            (
                CredentialFlags {
                    stdinrpcpass: true,
                    ..Default::default()
                },
                "-stdinrpcpass",
            ),
        ] {
            let err = resolve_bearer(Some(&path), None, creds).unwrap_err();
            assert!(err.contains(name), "{err}");
        }
    }

    #[test]
    fn the_environment_is_used_unless_the_command_line_names_a_credential() {
        let (token, source) =
            resolve_bearer(None, Some("env-token".into()), CredentialFlags::default())
                .unwrap()
                .unwrap();
        assert_eq!(token.as_str(), "env-token");
        assert_eq!(source, BearerSource::Env);
        let creds = CredentialFlags {
            rpcpassword: true,
            ..Default::default()
        };
        assert!(
            resolve_bearer(None, Some("env-token".into()), creds)
                .unwrap()
                .is_none()
        );
        assert!(
            resolve_bearer(
                None,
                Some(std::ffi::OsString::new()),
                CredentialFlags::default()
            )
            .unwrap()
            .is_none()
        );
        assert!(
            resolve_bearer(None, None, CredentialFlags::default())
                .unwrap()
                .is_none()
        );
        assert!(resolve_bearer(None, Some("a b".into()), CredentialFlags::default()).is_err());
    }
}
