//! Pure-Rust OpenSSH `SSHSIG` PEM armor parser, `DrongoHybridPq` (`drongosig-pq` via
//! [`AgilePeerIdentity::verify_sig`]) commit/capsule verifier, global-config-only GPG batch
//! sanitizer, and [`GitCliSandbox`] (enforcing `interlinked_policy::command_guard` and
//! `interlinked_sandbox::run_sandboxed_with_network`).

use std::path::{Path, PathBuf};

use interlinked_core::config::RepoConfig;
use interlinked_crypto::{
    AgilePeerIdentity, AgilePeerKeypair, HYBRID_SIG_BYTES, HYBRID_SIGN_PK_BYTES,
    HybridSignPublicKey, HybridSignature,
};
use interlinked_policy::command_guard::parse_and_guard_command;
use interlinked_policy::{Decision, evaluate_command};
use interlinked_sandbox::{ExecRequest, ExecResult, NetworkMode, run_sandboxed_with_network};

use crate::GitError;
use crate::ed25519_ssh::{
    build_sshsig_signed_data, ed25519_public_key_from_seed, ed25519_sign, ed25519_verify,
};

/// Domain-separation label for `drongosig-pq` commit and `ShadowCapsule` signatures.
pub const DRONGO_PQ_SIG_DOMAIN: &[u8] = b"drongosig-pq-v1";

const SSHSIG_BEGIN: &str = "-----BEGIN SSH SIGNATURE-----";
const SSHSIG_END: &str = "-----END SSH SIGNATURE-----";
const DRONGOSIG_BEGIN: &str = "-----BEGIN DRONGO PQ SIGNATURE-----";
const DRONGOSIG_END: &str = "-----END DRONGO PQ SIGNATURE-----";

const ALLOWED_GPG_BINARIES: &[&str] = &["gpg", "gpg2", "gpgsm", "sqv"];

/// Classified commit or capsule signature envelope format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureKind {
    Unsigned,
    SshSig,
    DrongoHybridPq,
    OpenPgp,
    X509,
}

/// Fast allocation-free classifier over a commit header or PEM armor block.
#[must_use]
pub fn classify_signature(armor_or_header: &str) -> SignatureKind {
    if armor_or_header.contains(DRONGOSIG_BEGIN) || armor_or_header.contains("drongosig-pq:") {
        SignatureKind::DrongoHybridPq
    } else if armor_or_header.contains(SSHSIG_BEGIN) {
        SignatureKind::SshSig
    } else if armor_or_header.contains("-----BEGIN PGP SIGNATURE-----") {
        SignatureKind::OpenPgp
    } else if armor_or_header.contains("-----BEGIN SIGNED MESSAGE-----")
        || armor_or_header.contains("-----BEGIN PKCS7-----")
    {
        SignatureKind::X509
    } else {
        SignatureKind::Unsigned
    }
}

/// Parsed OpenSSH `PROTOCOL.sshsig` v1 signature envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedSshSig {
    pub version: u32,
    pub key_type: String,
    pub public_key: Vec<u8>,
    pub namespace: String,
    pub hash_algorithm: String,
    pub sig_type: String,
    pub signature: Vec<u8>,
}

/// Parses an OpenSSH `-----BEGIN SSH SIGNATURE-----` PEM armor block in pure Rust.
pub fn parse_sshsig_pem(pem: &str) -> Result<ParsedSshSig, GitError> {
    parse_sshsig_pem_with_reserved(pem).map(|(parsed, _reserved)| parsed)
}

fn parse_sshsig_pem_with_reserved(pem: &str) -> Result<(ParsedSshSig, Vec<u8>), GitError> {
    let raw = extract_pem_payload(pem, SSHSIG_BEGIN, SSHSIG_END)?;
    if raw.len() < 10 || &raw[..6] != b"SSHSIG" {
        return Err(GitError::SignatureInvalid(
            "missing 'SSHSIG' 6-byte magic preamble".to_string(),
        ));
    }
    let mut pos = 6usize;
    let version = read_ssh_u32(&raw, &mut pos)?;
    if version != 1 {
        return Err(GitError::SignatureInvalid(format!(
            "unsupported SSHSIG version {version}"
        )));
    }

    let pubkey_blob = read_ssh_bytes(&raw, &mut pos)?;
    let namespace = read_ssh_string(&raw, &mut pos)?;
    if namespace.is_empty() {
        return Err(GitError::SignatureInvalid(
            "SSHSIG namespace must not be empty".to_string(),
        ));
    }
    let reserved = read_ssh_bytes(&raw, &mut pos)?.to_vec();
    let hash_algorithm = read_ssh_string(&raw, &mut pos)?;
    if !matches!(hash_algorithm.as_str(), "sha256" | "sha512") {
        return Err(GitError::SignatureInvalid(format!(
            "unsupported SSHSIG hash algorithm '{hash_algorithm}'"
        )));
    }
    let sig_blob = read_ssh_bytes(&raw, &mut pos)?;
    if pos != raw.len() {
        return Err(GitError::SignatureInvalid(
            "trailing bytes after SSHSIG envelope".to_string(),
        ));
    }

    let (key_type, public_key) = parse_nested_ssh_pair(pubkey_blob, "public key")?;
    let (sig_type, signature) = parse_nested_ssh_pair(sig_blob, "signature")?;

    Ok((
        ParsedSshSig {
            version,
            key_type,
            public_key,
            namespace,
            hash_algorithm,
            sig_type,
            signature,
        },
        reserved,
    ))
}

/// Encodes a [`ParsedSshSig`] into an OpenSSH `SSHSIG` PEM armor block.
#[must_use]
pub fn encode_sshsig_pem(sig: &ParsedSshSig) -> String {
    let mut pub_blob = Vec::new();
    write_ssh_bytes(&mut pub_blob, sig.key_type.as_bytes());
    write_ssh_bytes(&mut pub_blob, &sig.public_key);

    let mut sig_blob = Vec::new();
    write_ssh_bytes(&mut sig_blob, sig.sig_type.as_bytes());
    write_ssh_bytes(&mut sig_blob, &sig.signature);

    let mut raw = Vec::new();
    raw.extend_from_slice(b"SSHSIG");
    raw.extend_from_slice(&sig.version.to_be_bytes());
    write_ssh_bytes(&mut raw, &pub_blob);
    write_ssh_bytes(&mut raw, sig.namespace.as_bytes());
    write_ssh_bytes(&mut raw, b"");
    write_ssh_bytes(&mut raw, sig.hash_algorithm.as_bytes());
    write_ssh_bytes(&mut raw, &sig_blob);

    wrap_pem_armor(SSHSIG_BEGIN, SSHSIG_END, &raw)
}

/// Matches a [`ParsedSshSig`] public key and namespace against an OpenSSH `allowed_signers` text,
/// returning the matched signer principal on hit.
#[must_use]
pub fn match_ssh_allowed_signer(
    allowed_signers: &str,
    expected_namespace: &str,
    parsed: &ParsedSshSig,
) -> Option<String> {
    if parsed.namespace != expected_namespace {
        return None;
    }
    let mut expected_wire = Vec::new();
    write_ssh_bytes(&mut expected_wire, parsed.key_type.as_bytes());
    write_ssh_bytes(&mut expected_wire, &parsed.public_key);

    for raw_line in allowed_signers.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(principal) = match_single_allowed_line(line, &parsed.key_type, &expected_wire) {
            return Some(principal);
        }
    }
    None
}

fn match_single_allowed_line(line: &str, key_type: &str, expected_wire: &[u8]) -> Option<String> {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    if tokens.len() < 3 {
        return None;
    }
    let principal = tokens[0];
    let kt_pos = tokens.iter().position(|&t| t == key_type)?;
    let b64_key = *tokens.get(kt_pos + 1)?;
    let decoded = base64_decode(b64_key).ok()?;
    (decoded == expected_wire).then(|| principal.to_string())
}

/// Signs `payload` as an OpenSSH `PROTOCOL.sshsig` v1 `ssh-ed25519` (`sha512`) PEM signature block.
#[must_use]
pub fn sign_sshsig_ed25519(seed: &[u8; 32], namespace: &str, payload: &[u8]) -> String {
    let pub_key = ed25519_public_key_from_seed(seed);
    let signed_data =
        build_sshsig_signed_data(namespace, b"", "sha512", payload).unwrap_or_default();
    let sig = ed25519_sign(seed, &signed_data);
    let envelope = ParsedSshSig {
        version: 1,
        key_type: "ssh-ed25519".to_string(),
        public_key: pub_key.to_vec(),
        namespace: namespace.to_string(),
        hash_algorithm: "sha512".to_string(),
        sig_type: "ssh-ed25519".to_string(),
        signature: sig.to_vec(),
    };
    encode_sshsig_pem(&envelope)
}

/// Cryptographically verifies a [`ParsedSshSig`] (`ssh-ed25519`, `sha512` / `sha256`) over
/// `payload` under `expected_namespace`, returning the verified 32-byte `Ed25519` public key.
pub fn verify_sshsig_parsed(
    parsed: &ParsedSshSig,
    expected_namespace: &str,
    payload: &[u8],
) -> Result<[u8; 32], GitError> {
    verify_sshsig_with_reserved(parsed, b"", expected_namespace, payload)
}

fn verify_sshsig_with_reserved(
    parsed: &ParsedSshSig,
    reserved: &[u8],
    expected_namespace: &str,
    payload: &[u8],
) -> Result<[u8; 32], GitError> {
    if parsed.version != 1 {
        return Err(GitError::SignatureInvalid(format!(
            "unsupported SSHSIG version {}",
            parsed.version
        )));
    }
    if parsed.namespace != expected_namespace {
        return Err(GitError::SignatureInvalid(format!(
            "SSHSIG namespace '{}' != expected '{}'",
            parsed.namespace, expected_namespace
        )));
    }
    if parsed.key_type != "ssh-ed25519" || parsed.sig_type != "ssh-ed25519" {
        return Err(GitError::SignatureInvalid(format!(
            "unsupported SSHSIG key/signature algorithm '{}/{}' (expected ssh-ed25519)",
            parsed.key_type, parsed.sig_type
        )));
    }
    let pk: [u8; 32] = parsed.public_key.as_slice().try_into().map_err(|_| {
        GitError::SignatureInvalid("ssh-ed25519 public key must be 32 bytes".to_string())
    })?;
    let sig: [u8; 64] = parsed.signature.as_slice().try_into().map_err(|_| {
        GitError::SignatureInvalid("ssh-ed25519 signature must be 64 bytes".to_string())
    })?;

    let signed_data =
        build_sshsig_signed_data(&parsed.namespace, reserved, &parsed.hash_algorithm, payload)?;
    if !ed25519_verify(&pk, &signed_data, &sig) {
        return Err(GitError::SignatureInvalid(
            "SSHSIG ssh-ed25519 cryptographic signature verification failed".to_string(),
        ));
    }
    Ok(pk)
}

/// Parses and cryptographically verifies an OpenSSH `-----BEGIN SSH SIGNATURE-----` PEM envelope
/// against its embedded `ssh-ed25519` public key and `payload`.
pub fn verify_sshsig_pem(
    pem: &str,
    expected_namespace: &str,
    payload: &[u8],
) -> Result<ParsedSshSig, GitError> {
    let (parsed, reserved) = parse_sshsig_pem_with_reserved(pem)?;
    let _ = verify_sshsig_with_reserved(&parsed, &reserved, expected_namespace, payload)?;
    Ok(parsed)
}

/// Extracts the `gpgsig` header from raw Git commit bytes, reconstructs the canonical unsigned
/// commit payload, cryptographically verifies its `ssh-ed25519` `SSHSIG` envelope under namespace
/// `"git"`, and optionally authorizes the signer against `allowed_signers`.
pub fn verify_sshsig_commit(
    raw_commit: &[u8],
    allowed_signers: Option<&str>,
) -> Result<(ParsedSshSig, Option<String>), GitError> {
    let (sig_armor, unsigned_commit) = split_commit_gpgsig(raw_commit)?;
    let parsed = verify_sshsig_pem(&sig_armor, "git", unsigned_commit.as_bytes())?;
    let matched_principal = if let Some(allowed_text) = allowed_signers {
        let Some(principal) = match_ssh_allowed_signer(allowed_text, "git", &parsed) else {
            return Err(GitError::SignatureInvalid(
                "SSHSIG public key not present in allowed_signers for namespace 'git'".to_string(),
            ));
        };
        Some(principal)
    } else {
        None
    };
    Ok((parsed, matched_principal))
}

/// Signs `payload` with `keypair` under `DRONGO_PQ_SIG_DOMAIN` and returns a self-contained
/// `-----BEGIN DRONGO PQ SIGNATURE-----` PEM armor block (`1,984 B pub || 3,373 B sig = 5,357 B`).
#[must_use]
pub fn sign_drongo_pq(keypair: &AgilePeerKeypair, payload: &[u8]) -> String {
    let sig = keypair.sign(DRONGO_PQ_SIG_DOMAIN, payload);
    let pub_key = &keypair.identity().sign_pub;
    let mut wire = Vec::with_capacity(HYBRID_SIGN_PK_BYTES + HYBRID_SIG_BYTES);
    wire.extend_from_slice(pub_key.as_bytes());
    wire.extend_from_slice(sig.as_bytes());
    wrap_pem_armor(DRONGOSIG_BEGIN, DRONGOSIG_END, &wire)
}

/// Verifies a `DrongoHybridPq` (`drongosig-pq`) PEM block over `payload` in pure Rust via
/// [`AgilePeerIdentity::verify_sig`], returning the verified [`HybridSignPublicKey`].
pub fn verify_drongo_pq(
    armor: &str,
    payload: &[u8],
    expected_pub: Option<&HybridSignPublicKey>,
) -> Result<HybridSignPublicKey, GitError> {
    const EXPECTED_WIRE_LEN: usize = HYBRID_SIGN_PK_BYTES + HYBRID_SIG_BYTES;
    let raw = extract_pem_payload(armor, DRONGOSIG_BEGIN, DRONGOSIG_END)?;
    if raw.len() != EXPECTED_WIRE_LEN {
        return Err(GitError::SignatureInvalid(format!(
            "drongosig-pq wire length {} != {EXPECTED_WIRE_LEN}",
            raw.len()
        )));
    }
    let sign_pub =
        HybridSignPublicKey::from_slice(&raw[..HYBRID_SIGN_PK_BYTES]).ok_or_else(|| {
            GitError::SignatureInvalid("drongosig-pq invalid public key bytes".to_string())
        })?;
    let sig = HybridSignature::from_slice(&raw[HYBRID_SIGN_PK_BYTES..]).ok_or_else(|| {
        GitError::SignatureInvalid("drongosig-pq invalid signature bytes".to_string())
    })?;

    if let Some(expected) = expected_pub
        && expected != &sign_pub
    {
        return Err(GitError::SignatureInvalid(
            "drongosig-pq public key does not match expected signer".to_string(),
        ));
    }

    if !AgilePeerIdentity::verify_sig(&sign_pub, DRONGO_PQ_SIG_DOMAIN, payload, &sig) {
        return Err(GitError::SignatureInvalid(
            "drongosig-pq hybrid post-quantum signature verification failed".to_string(),
        ));
    }
    Ok(sign_pub)
}

/// Extracts the `gpgsig` header from raw Git commit bytes, reconstructs the canonical unsigned
/// commit payload, and verifies its `DrongoHybridPq` signature.
pub fn verify_drongo_pq_commit(
    raw_commit: &[u8],
    expected_pub: Option<&HybridSignPublicKey>,
) -> Result<HybridSignPublicKey, GitError> {
    let (sig_armor, unsigned_commit) = split_commit_gpgsig(raw_commit)?;
    verify_drongo_pq(&sig_armor, unsigned_commit.as_bytes(), expected_pub)
}

fn split_commit_gpgsig(raw_commit: &[u8]) -> Result<(String, String), GitError> {
    let text = std::str::from_utf8(raw_commit)
        .map_err(|_| GitError::CorruptObject("non-UTF8 signed commit".to_string()))?;
    let (hdr_block, body) = text.split_once("\n\n").ok_or_else(|| {
        GitError::CorruptObject("commit missing header/body separator".to_string())
    })?;

    let mut sig_armor = String::new();
    let mut unsigned_lines = Vec::new();
    let mut in_gpgsig = false;

    for line in hdr_block.split('\n') {
        if in_gpgsig {
            if let Some(cont) = line.strip_prefix(' ') {
                sig_armor.push('\n');
                sig_armor.push_str(cont);
                continue;
            }
            in_gpgsig = false;
        }
        if let Some(first_sig_line) = line.strip_prefix("gpgsig ") {
            in_gpgsig = true;
            sig_armor.push_str(first_sig_line);
            continue;
        }
        unsigned_lines.push(line);
    }

    if sig_armor.is_empty() {
        return Err(GitError::SignatureInvalid(
            "commit contains no gpgsig header".to_string(),
        ));
    }
    let mut unsigned_commit = unsigned_lines.join("\n");
    unsigned_commit.push_str("\n\n");
    unsigned_commit.push_str(body);
    Ok((sig_armor, unsigned_commit))
}

// ---------------------------------------------------------------------------
// Global-Config-Only GPG Sanitizer & GitCliSandbox
// ---------------------------------------------------------------------------

/// Detects whether a repository-local `.git/config` attempts to override `[gpg] program`
/// or `gpg.*.program` (a classic untrusted-repo RCE vector that MUST be ignored/rejected).
#[must_use]
pub fn has_local_gpg_override(local_git_config: &str) -> bool {
    let mut in_gpg_section = false;
    for raw_line in local_git_config.lines() {
        let line = raw_line.split(['#', ';']).next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if let Some(sec) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            let lower = sec.trim().to_ascii_lowercase();
            in_gpg_section = lower == "gpg" || lower.starts_with("gpg ");
            continue;
        }
        if in_gpg_section
            && let Some((k, _)) = line.split_once('=')
            && k.trim().eq_ignore_ascii_case("program")
        {
            return true;
        }
    }
    false
}

/// Validates and sanitizes a `gpg.program` path read strictly from system/global Git config.
///
/// Rejects inline arguments, whitespace, `..` traversal, shell metacharacters, and any binary
/// basename outside `["gpg", "gpg2", "gpgsm", "sqv"]`.
pub fn sanitize_global_gpg_program(global_value: Option<&str>) -> Result<String, GitError> {
    let raw = global_value.unwrap_or("gpg").trim();
    if raw.is_empty() {
        return Ok("gpg".to_string());
    }
    if raw.chars().any(|c| {
        c.is_whitespace()
            || c.is_control()
            || matches!(
                c,
                ';' | '|' | '&' | '$' | '`' | '(' | ')' | '<' | '>' | '"' | '\''
            )
    }) {
        return Err(GitError::PolicyDenied(format!(
            "rejected metacharacters or inline args in global gpg.program '{raw}'"
        )));
    }
    let normalized = raw.replace('\\', "/");
    if normalized.split('/').any(|seg| seg == "..") {
        return Err(GitError::PolicyDenied(
            "rejected '..' path traversal in global gpg.program".to_string(),
        ));
    }
    let base = normalized
        .rsplit('/')
        .next()
        .unwrap_or(&normalized)
        .to_ascii_lowercase();
    let stem = base.strip_suffix(".exe").unwrap_or(&base);
    if !ALLOWED_GPG_BINARIES.contains(&stem) {
        return Err(GitError::PolicyDenied(format!(
            "untrusted gpg verifier binary '{stem}'"
        )));
    }
    let _ = parse_and_guard_command(raw)
        .map_err(|v| GitError::PolicyDenied(format!("command_guard blocked gpg.program: {v}")))?;
    Ok(raw.to_string())
}

/// Bounded Git / GPG subprocess sandbox routing every invocation through
/// `interlinked_policy::command_guard` and `interlinked_sandbox::run_sandboxed_with_network`.
#[derive(Debug, Clone)]
pub struct GitCliSandbox {
    pub cwd: PathBuf,
    pub policy_cfg: RepoConfig,
    pub network_mode: NetworkMode,
    pub timeout_secs: u64,
}

impl GitCliSandbox {
    /// Creates a new sandboxed Git runner rooted at `cwd` with default `NetworkMode::None`.
    #[must_use]
    pub fn new(cwd: &Path, policy_cfg: RepoConfig) -> Self {
        let timeout_secs = policy_cfg.timeout_secs.max(10);
        Self {
            cwd: cwd.to_path_buf(),
            policy_cfg,
            network_mode: NetworkMode::None,
            timeout_secs,
        }
    }

    /// Overrides the network isolation mode (e.g. `NetworkMode::Full` for user-initiated `fetch`).
    #[must_use]
    pub fn with_network(mut self, mode: NetworkMode) -> Self {
        self.network_mode = mode;
        self
    }

    /// Validates `git <args>` against `command_guard` (`CVE-2026-49959` flag smuggling, BiDi,
    /// `ext::` remotes, `-c core.sshCommand`, etc.) and `evaluate_command`, then executes inside
    /// `interlinked-sandbox`.
    pub fn run_git(&self, args: &[&str]) -> Result<ExecResult, GitError> {
        let str_args: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
        self.validate_and_exec("git", &str_args, true, self.network_mode)
    }

    /// Runs a batch OpenPGP/X.509 signature verification command using a global-config-only
    /// sanitized verifier binary under `NetworkMode::None`.
    pub fn verify_gpg_detached(
        &self,
        global_gpg_program: Option<&str>,
        sig_file: &Path,
        payload_file: &Path,
    ) -> Result<ExecResult, GitError> {
        let program = sanitize_global_gpg_program(global_gpg_program)?;
        let sig_str = path_to_safe_arg(sig_file)?;
        let payload_str = path_to_safe_arg(payload_file)?;
        let args = vec![
            "--status-fd=1".to_string(),
            "--batch".to_string(),
            "--no-tty".to_string(),
            "--verify".to_string(),
            "--".to_string(),
            sig_str,
            payload_str,
        ];
        self.validate_and_exec(&program, &args, false, NetworkMode::None)
    }

    fn validate_and_exec(
        &self,
        program: &str,
        args: &[String],
        check_repo_policy: bool,
        net_mode: NetworkMode,
    ) -> Result<ExecResult, GitError> {
        let quoted_cmd = render_shell_safe_line(program, args)?;
        let nodes = parse_and_guard_command(&quoted_cmd)
            .map_err(|v| GitError::PolicyDenied(v.to_string()))?;
        if nodes.len() != 1 {
            return Err(GitError::PolicyDenied(
                "GitCliSandbox permits exactly one command node without chaining".to_string(),
            ));
        }

        if check_repo_policy {
            let verdict = evaluate_command(&self.policy_cfg, &quoted_cmd);
            if verdict.decision == Decision::Deny {
                return Err(GitError::PolicyDenied(verdict.reason));
            }
        }

        let req = ExecRequest {
            program: program.to_string(),
            args: args.to_vec(),
            cwd: self.cwd.clone(),
            sandbox: self.policy_cfg.sandbox,
            timeout_secs: self.timeout_secs,
            scrub_secrets: true,
        };
        run_sandboxed_with_network(&req, net_mode).map_err(GitError::from)
    }
}

fn path_to_safe_arg(path: &Path) -> Result<String, GitError> {
    let s = path.to_str().ok_or_else(|| {
        GitError::PolicyDenied("non-UTF8 path rejected by GPG batch verifier".to_string())
    })?;
    if s.is_empty() || s.contains('\0') || s.starts_with('-') {
        return Err(GitError::PolicyDenied(format!(
            "unsafe GPG file argument '{s}'"
        )));
    }
    Ok(s.to_string())
}

fn render_shell_safe_line(program: &str, args: &[String]) -> Result<String, GitError> {
    if program.is_empty() || program.contains('\0') {
        return Err(GitError::PolicyDenied(
            "invalid empty/NUL program".to_string(),
        ));
    }
    let mut parts = Vec::with_capacity(args.len() + 1);
    parts.push(single_quote_token(program)?);
    for arg in args {
        parts.push(single_quote_token(arg)?);
    }
    Ok(parts.join(" "))
}

fn single_quote_token(tok: &str) -> Result<String, GitError> {
    if tok.contains('\0') {
        return Err(GitError::PolicyDenied(
            "NUL byte in command token".to_string(),
        ));
    }
    if !tok.is_empty()
        && tok.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'/' | b':' | b'=')
        })
    {
        return Ok(tok.to_string());
    }
    let escaped = tok.replace('\'', "'\\''");
    Ok(format!("'{escaped}'"))
}

// ---------------------------------------------------------------------------
// SSH Wire & RFC 4648 Base64 Helpers
// ---------------------------------------------------------------------------

fn read_ssh_u32(buf: &[u8], pos: &mut usize) -> Result<u32, GitError> {
    let s = buf
        .get(*pos..*pos + 4)
        .ok_or_else(|| GitError::SignatureInvalid("truncated SSH u32".to_string()))?;
    *pos += 4;
    Ok(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_ssh_bytes<'a>(buf: &'a [u8], pos: &mut usize) -> Result<&'a [u8], GitError> {
    let len = read_ssh_u32(buf, pos)? as usize;
    let s = buf
        .get(*pos..*pos + len)
        .ok_or_else(|| GitError::SignatureInvalid("truncated SSH byte string".to_string()))?;
    *pos += len;
    Ok(s)
}

fn read_ssh_string(buf: &[u8], pos: &mut usize) -> Result<String, GitError> {
    let bytes = read_ssh_bytes(buf, pos)?;
    std::str::from_utf8(bytes)
        .map(str::to_string)
        .map_err(|_| GitError::SignatureInvalid("non-UTF8 SSH string".to_string()))
}

fn parse_nested_ssh_pair(blob: &[u8], label: &str) -> Result<(String, Vec<u8>), GitError> {
    let mut pos = 0usize;
    let kind = read_ssh_string(blob, &mut pos)?;
    let raw = read_ssh_bytes(blob, &mut pos)?;
    if pos != blob.len() {
        return Err(GitError::SignatureInvalid(format!(
            "trailing bytes in nested SSH {label} blob"
        )));
    }
    Ok((kind, raw.to_vec()))
}

fn write_ssh_bytes(out: &mut Vec<u8>, data: &[u8]) {
    let len = u32::try_from(data.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(data);
}

fn extract_pem_payload(
    pem: &str,
    begin_marker: &str,
    end_marker: &str,
) -> Result<Vec<u8>, GitError> {
    let mut inside = false;
    let mut saw_end = false;
    let mut b64 = String::new();
    for raw_line in pem.lines() {
        let line = raw_line.trim();
        if line == begin_marker {
            inside = true;
            continue;
        }
        if line == end_marker && inside {
            saw_end = true;
            break;
        }
        if inside && !line.is_empty() {
            b64.push_str(line);
        }
    }
    if !inside || !saw_end {
        return Err(GitError::SignatureInvalid(format!(
            "missing PEM armor markers '{begin_marker}' .. '{end_marker}'"
        )));
    }
    base64_decode(&b64)
}

fn wrap_pem_armor(begin_marker: &str, end_marker: &str, raw: &[u8]) -> String {
    let b64 = base64_encode(raw);
    let mut out = String::new();
    out.push_str(begin_marker);
    out.push('\n');
    for chunk in b64.as_bytes().chunks(70) {
        out.push_str(&String::from_utf8_lossy(chunk));
        out.push('\n');
    }
    out.push_str(end_marker);
    out
}

const B64_ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn base64_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(chunk.get(1).copied().unwrap_or(0));
        let b2 = u32::from(chunk.get(2).copied().unwrap_or(0));
        let triple = (b0 << 16) | (b1 << 8) | b2;

        out.push(char::from(B64_ALPHABET[((triple >> 18) & 0x3F) as usize]));
        out.push(char::from(B64_ALPHABET[((triple >> 12) & 0x3F) as usize]));
        if chunk.len() > 1 {
            out.push(char::from(B64_ALPHABET[((triple >> 6) & 0x3F) as usize]));
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(char::from(B64_ALPHABET[(triple & 0x3F) as usize]));
        } else {
            out.push('=');
        }
    }
    out
}

const fn b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn base64_decode(input: &str) -> Result<Vec<u8>, GitError> {
    let clean: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if clean.is_empty() || !clean.len().is_multiple_of(4) {
        return Err(GitError::SignatureInvalid(
            "invalid base64 length".to_string(),
        ));
    }
    let mut out = Vec::with_capacity((clean.len() / 4) * 3);
    for quad in clean.as_chunks::<4>().0 {
        decode_b64_quad(quad, &mut out)?;
    }
    Ok(out)
}

fn decode_b64_quad(quad: &[u8], out: &mut Vec<u8>) -> Result<(), GitError> {
    let v0 = b64_val(quad[0])
        .ok_or_else(|| GitError::SignatureInvalid("invalid base64 character".to_string()))?;
    let v1 = b64_val(quad[1])
        .ok_or_else(|| GitError::SignatureInvalid("invalid base64 character".to_string()))?;
    out.push((v0 << 2) | (v1 >> 4));

    if quad[2] == b'=' {
        if quad[3] != b'=' {
            return Err(GitError::SignatureInvalid(
                "malformed base64 padding".to_string(),
            ));
        }
        return Ok(());
    }
    let v2 = b64_val(quad[2])
        .ok_or_else(|| GitError::SignatureInvalid("invalid base64 character".to_string()))?;
    out.push((v1 << 4) | (v2 >> 2));

    if quad[3] == b'=' {
        return Ok(());
    }
    let v3 = b64_val(quad[3])
        .ok_or_else(|| GitError::SignatureInvalid("invalid base64 character".to_string()))?;
    out.push((v2 << 6) | v3);
    Ok(())
}

#[cfg(test)]
mod tests {
    use drongo_cas::GitOid20;

    use super::*;
    use crate::odb::{GitCommit, encode_commit};

    #[test]
    fn sshsig_pem_roundtrip_and_allowed_signers_matching() {
        let sample = ParsedSshSig {
            version: 1,
            key_type: "ssh-ed25519".to_string(),
            public_key: vec![0x42; 32],
            namespace: "git".to_string(),
            hash_algorithm: "sha512".to_string(),
            sig_type: "ssh-ed25519".to_string(),
            signature: vec![0x99; 64],
        };
        let pem = encode_sshsig_pem(&sample);
        assert_eq!(classify_signature(&pem), SignatureKind::SshSig);
        let parsed = parse_sshsig_pem(&pem).unwrap();
        assert_eq!(parsed, sample);

        let mut key_wire = Vec::new();
        write_ssh_bytes(&mut key_wire, b"ssh-ed25519");
        write_ssh_bytes(&mut key_wire, &[0x42; 32]);
        let allowed = format!(
            "# trusted devs\nsam@interlinked.dev namespaces=\"git\" ssh-ed25519 {}\n",
            base64_encode(&key_wire)
        );
        assert_eq!(
            match_ssh_allowed_signer(&allowed, "git", &parsed).as_deref(),
            Some("sam@interlinked.dev")
        );
        assert_eq!(match_ssh_allowed_signer(&allowed, "file", &parsed), None);
    }

    #[test]
    fn sshsig_ed25519_cryptographic_verification_and_bit_flip_rejection() {
        let seed = [0x3C; 32];
        let pk = ed25519_public_key_from_seed(&seed);
        let mut commit = GitCommit {
            tree: GitOid20([0x22; 20]),
            parents: vec![GitOid20([0x33; 20])],
            author: "Sam <sam@interlinked.dev> 1767000123 +0000".to_string(),
            committer: "Sam <sam@interlinked.dev> 1767000123 +0000".to_string(),
            extra_headers: vec![],
            message: "feat(git): verify real SSHSIG Ed25519 commit signatures\n".to_string(),
        };
        let unsigned_payload = encode_commit(&commit);
        let pem = sign_sshsig_ed25519(&seed, "git", &unsigned_payload);

        let verified = verify_sshsig_pem(&pem, "git", &unsigned_payload).unwrap();
        assert_eq!(verified.public_key, pk);
        assert!(verify_sshsig_pem(&pem, "file", &unsigned_payload).is_err());

        // 1-bit payload tampering must fail verification!
        let mut tampered_payload = unsigned_payload.clone();
        let last_idx = tampered_payload.len() - 2;
        tampered_payload[last_idx] ^= 0x01;
        assert!(verify_sshsig_pem(&pem, "git", &tampered_payload).is_err());

        // 1-bit signature tampering inside PEM must fail verification!
        let mut bad_parsed = verified;
        bad_parsed.signature[9] ^= 0x04;
        let bad_pem = encode_sshsig_pem(&bad_parsed);
        assert!(verify_sshsig_pem(&bad_pem, "git", &unsigned_payload).is_err());

        // End-to-end signed Git commit + allowed_signers authorization
        let mut key_wire = Vec::new();
        write_ssh_bytes(&mut key_wire, b"ssh-ed25519");
        write_ssh_bytes(&mut key_wire, &pk);
        let allowed_signers = format!(
            "sam@interlinked.dev namespaces=\"git\" ssh-ed25519 {}\n",
            base64_encode(&key_wire)
        );
        commit.extra_headers.push(("gpgsig".to_string(), pem));
        let signed_commit = encode_commit(&commit);
        let (_parsed_ok, principal) =
            verify_sshsig_commit(&signed_commit, Some(&allowed_signers)).unwrap();
        assert_eq!(principal.as_deref(), Some("sam@interlinked.dev"));

        let mut tampered_commit = signed_commit;
        let end = tampered_commit.len() - 2;
        tampered_commit[end] ^= 0x01;
        assert!(verify_sshsig_commit(&tampered_commit, Some(&allowed_signers)).is_err());
    }

    #[test]
    fn drongo_hybrid_pq_commit_sign_and_verify_detects_tampering() {
        let kp = AgilePeerKeypair::from_seed(&[0x7A; 32]);
        let mut commit = GitCommit {
            tree: GitOid20([0x11; 20]),
            parents: vec![],
            author: "Drongo <pq@interlinked.dev> 1767000000 +0000".to_string(),
            committer: "Drongo <pq@interlinked.dev> 1767000000 +0000".to_string(),
            extra_headers: vec![],
            message: "feat: post-quantum signed milestone\n".to_string(),
        };
        let unsigned_bytes = encode_commit(&commit);
        let armor = sign_drongo_pq(&kp, &unsigned_bytes);
        assert_eq!(classify_signature(&armor), SignatureKind::DrongoHybridPq);

        commit.extra_headers.push(("gpgsig".to_string(), armor));
        let signed_commit_bytes = encode_commit(&commit);

        let verified_pk =
            verify_drongo_pq_commit(&signed_commit_bytes, Some(&kp.identity().sign_pub)).unwrap();
        assert_eq!(verified_pk, kp.identity().sign_pub);

        // Tampering with commit message must fail verification!
        let mut tampered = signed_commit_bytes;
        let last = tampered.len() - 2;
        tampered[last] ^= 0x01;
        assert!(verify_drongo_pq_commit(&tampered, None).is_err());
    }

    #[test]
    fn global_gpg_sanitizer_and_git_cli_sandbox_block_rce_vectors() {
        assert!(has_local_gpg_override("[gpg]\n\tprogram = /tmp/evil.sh\n"));
        assert!(!has_local_gpg_override("[core]\n\tbare = false\n"));

        assert_eq!(sanitize_global_gpg_program(None).unwrap(), "gpg");
        assert_eq!(
            sanitize_global_gpg_program(Some("/usr/bin/gpg2")).unwrap(),
            "/usr/bin/gpg2"
        );
        assert!(sanitize_global_gpg_program(Some("sh -c id")).is_err());
        assert!(sanitize_global_gpg_program(Some("/usr/bin/python3")).is_err());
        assert!(sanitize_global_gpg_program(Some("../gpg")).is_err());

        let cwd = std::env::current_dir().unwrap();
        let sandbox = GitCliSandbox::new(&cwd, RepoConfig::default());
        // CVE-2026-49959 / arbitrary config execution must be denied before spawn!
        assert!(
            sandbox
                .run_git(&["-c", "core.sshCommand=evil", "fetch"])
                .is_err()
        );
        assert!(
            sandbox
                .run_git(&["fetch", "--upload-pack=/tmp/evil"])
                .is_err()
        );
    }
}
