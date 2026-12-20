'use strict';
// MCPGrade Module 2: Post-Quantum (PQC) readiness probing and grading.
// Zero dependencies, Node built-ins only (tls, net).
//
// probeTls(host, port, options) opens a real TLS connection and reports what
// was actually negotiated: protocol, cipher, key-exchange group, and the peer
// certificate. gradePqc(probe) is a pure function that scores that report
// against the NIST IR 8547 / CNSA 2.0 / EU PQC migration roadmaps.
//
// Grading calibration note: a classical-only TLS 1.3 site with a valid RSA
// certificate MUST land in the C range (working today, not quantum-ready).
// Classical key exchange therefore costs two high findings (the algorithm is
// quantum-vulnerable and deprecated after 2030 under IR 8547, and traffic
// recorded today is exposed to harvest-now-decrypt-later), and a classical
// certificate signature costs one low finding, for 100 - 12 - 12 - 3 = 73 = C.

const tls = require('tls');
const net = require('net');

const DEFAULT_TIMEOUT_MS = 10000;

// ---------------------------------------------------------------------------
// Probing
// ---------------------------------------------------------------------------

function stringifyName(name) {
  // getPeerCertificate() gives subject/issuer as objects; the X509 API gives
  // strings. Normalise both to a comparable string for the self-signed check.
  if (name == null) return '';
  if (typeof name === 'string') return name;
  return Object.keys(name).sort().map((k) => `${k}=${name[k]}`).join(',');
}

function deriveKeyInfo(legacyCert, x509Cert) {
  let keyType = null;
  let keyBits = null;
  if (x509Cert && x509Cert.publicKey) {
    const pk = x509Cert.publicKey;
    if (pk.asymmetricKeyType) keyType = String(pk.asymmetricKeyType).toUpperCase();
    const details = pk.asymmetricKeyDetails || {};
    if (typeof details.modulusLength === 'number') keyBits = details.modulusLength;
  }
  if (legacyCert) {
    if (!keyType) {
      if (legacyCert.modulus || legacyCert.exponent) keyType = 'RSA';
      else if (legacyCert.asn1Curve || legacyCert.nistCurve) keyType = 'EC';
    }
    if (keyBits == null && typeof legacyCert.bits === 'number') keyBits = legacyCert.bits;
  }
  return { keyType, keyBits };
}

// IANA TLS supported-group ids for the groups this scanner reports, used
// when a runtime exposes the negotiated group's id but not its name.
const GROUP_ID_NAMES = {
  23: 'secp256r1', 24: 'secp384r1', 25: 'secp521r1', 29: 'X25519', 30: 'X448',
  256: 'ffdhe2048', 257: 'ffdhe3072', 258: 'ffdhe4096',
  4587: 'SecP256r1MLKEM768', 4588: 'X25519MLKEM768', 4589: 'SecP384r1MLKEM1024',
};

// Post-quantum hybrid groups, in mainstream client preference order.
const PQ_GROUP_CANDIDATES = ['X25519MLKEM768', 'SecP256r1MLKEM768', 'SecP384r1MLKEM1024'];

// One handshake offering exactly one group. Resolves true only when the
// handshake completes (the server accepted that group); false on any
// failure, including a runtime that does not know the group name at all.
function confirmGroup(host, port, options, group) {
  return new Promise((resolve) => {
    let s;
    try {
      s = tls.connect({
        host, port,
        servername: options.servername || (net.isIP(host) ? undefined : host),
        rejectUnauthorized: false,
        ecdhCurve: group,
      });
    } catch (_) { resolve(false); return; }
    const done = (v) => { try { s.destroy(); } catch (_) { /* gone */ } resolve(v); };
    s.setTimeout(5000, () => done(false));
    s.once('error', () => done(false));
    s.once('secureConnect', () => done(true));
  });
}

function probeTls(host, port = 443, options = {}) {
  return new Promise((resolve, reject) => {
    if (!host || typeof host !== 'string') {
      reject(new Error('probeTls: host is required'));
      return;
    }
    const timeoutMs = options.timeoutMs != null ? options.timeoutMs
      : (options.timeout != null ? options.timeout : DEFAULT_TIMEOUT_MS);
    const startedAt = Date.now();
    let settled = false;

    const fail = (err) => {
      if (settled) return;
      settled = true;
      try { socket.destroy(); } catch (_) { /* already gone */ }
      // Plain Error, host and port only: no credentials or options are echoed.
      const reason = (err && (err.code || err.message)) || 'unknown error';
      reject(new Error(`TLS probe failed for ${host}:${port}: ${reason}`));
    };

    const socket = tls.connect({
      host,
      port,
      // SNI only makes sense for names, not IP literals.
      servername: options.servername || (net.isIP(host) ? undefined : host),
      // Never abort on an unauthorised certificate: an expired or self-signed
      // cert is exactly what a scanner needs to inspect. Authorisation is
      // reported via `authorized` / `authorizationError` instead.
      rejectUnauthorized: false,
    });

    socket.setTimeout(timeoutMs, () => {
      fail(new Error(`timed out after ${timeoutMs}ms`));
    });
    socket.once('error', fail);
    socket.once('timeout', () => fail(new Error(`timed out after ${timeoutMs}ms`)));

    socket.once('secureConnect', async () => {
      if (settled) return;
      settled = true;
      try {
        const cipherRaw = (typeof socket.getCipher === 'function' && socket.getCipher()) || {};
        const cipher = {
          name: cipherRaw.name || null,
          standardName: cipherRaw.standardName || null,
          version: cipherRaw.version || null,
        };
        const protocol = (typeof socket.getProtocol === 'function' && socket.getProtocol()) || null;

        // Negotiated key-exchange group. Node exposes it via
        // getEphemeralKeyInfo() (e.g. { type: 'TLSGroup', name:
        // 'X25519MLKEM768' } on TLS 1.3, or an ECDHE curve name on TLS 1.2).
        // If this runtime does not expose a group name, report null honestly
        // with groupSource 'unavailable' rather than guessing.
        let keyExchangeGroup = null;
        let groupSource = 'unavailable';
        try {
          const eph = typeof socket.getEphemeralKeyInfo === 'function' ? socket.getEphemeralKeyInfo() : null;
          if (eph && eph.name) {
            keyExchangeGroup = String(eph.name);
            groupSource = 'ephemeralKeyInfo';
          } else if (eph && typeof eph.id === 'number' && GROUP_ID_NAMES[eph.id]) {
            // Some runtimes expose the IANA group id but no name (seen for
            // hybrid ML-KEM groups, whose name the runtime's table lacks).
            keyExchangeGroup = GROUP_ID_NAMES[eph.id];
            groupSource = 'ephemeralKeyInfoId';
          }
        } catch (_) { /* leave unavailable */ }

        // Confirmation-probe fallback: some runtimes negotiate a hybrid
        // ML-KEM group but report no name and no id for it (observed live
        // against BoringSSL hosts on the production runtime: classical
        // groups came back named, ML-KEM hosts came back null). Offer ONE
        // candidate group per fresh handshake; a handshake that succeeds
        // with only that group on offer proves the server negotiates it.
        // Mainstream clients offer the ML-KEM hybrids first, so the first
        // candidate the server accepts is what such a client negotiates.
        if (!keyExchangeGroup && protocol === 'TLSv1.3') {
          for (const candidate of PQ_GROUP_CANDIDATES) {
            const ok = await confirmGroup(host, port, options, candidate);
            if (ok) { keyExchangeGroup = candidate; groupSource = 'confirmation-probe'; break; }
          }
        }

        const legacyCert = (typeof socket.getPeerCertificate === 'function' && socket.getPeerCertificate()) || null;
        let x509Cert = null;
        try { x509Cert = typeof socket.getPeerX509Certificate === 'function' ? socket.getPeerX509Certificate() : null; } catch (_) { x509Cert = null; }

        let cert = null;
        if (legacyCert && Object.keys(legacyCert).length) {
          const validToDate = (x509Cert && x509Cert.validToDate) || (legacyCert.valid_to ? new Date(legacyCert.valid_to) : null);
          const validFromDate = (x509Cert && x509Cert.validFromDate) || (legacyCert.valid_from ? new Date(legacyCert.valid_from) : null);
          const now = new Date();
          const { keyType, keyBits } = deriveKeyInfo(legacyCert, x509Cert);
          // Signature algorithm: cert.sigalg on the legacy object where the
          // runtime provides it, otherwise the X509 certificate's
          // signatureAlgorithm (e.g. 'sha256WithRSAEncryption').
          const signatureAlgorithm = legacyCert.sigalg
            || (x509Cert && x509Cert.signatureAlgorithm)
            || null;
          cert = {
            subject: legacyCert.subject != null ? legacyCert.subject : (x509Cert ? x509Cert.subject : null),
            issuer: legacyCert.issuer != null ? legacyCert.issuer : (x509Cert ? x509Cert.issuer : null),
            validFrom: validFromDate && !isNaN(validFromDate) ? validFromDate.toISOString() : (legacyCert.valid_from || null),
            validTo: validToDate && !isNaN(validToDate) ? validToDate.toISOString() : (legacyCert.valid_to || null),
            daysRemaining: validToDate && !isNaN(validToDate) ? Math.floor((validToDate - now) / 86400000) : null,
            signatureAlgorithm,
            keyType,
            keyBits,
            expired: validToDate && !isNaN(validToDate) ? validToDate < now : false,
            selfSigned: stringifyName(legacyCert.subject != null ? legacyCert.subject : (x509Cert && x509Cert.subject))
              === stringifyName(legacyCert.issuer != null ? legacyCert.issuer : (x509Cert && x509Cert.issuer)),
          };
        }

        const authError = socket.authorizationError;
        const result = {
          host,
          port,
          protocol,
          cipher,
          keyExchangeGroup,
          groupSource,
          cert,
          authorized: !!socket.authorized,
          authorizationError: authError ? String(authError.code || authError.message || authError) : null,
          latencyMs: Date.now() - startedAt,
          probedAt: new Date().toISOString(),
        };
        socket.destroy();
        resolve(result);
      } catch (err) {
        try { socket.destroy(); } catch (_) { /* already gone */ }
        const reason = (err && err.message) || 'unknown error';
        reject(new Error(`TLS probe failed for ${host}:${port}: ${reason}`));
      }
    });
  });
}

// ---------------------------------------------------------------------------
// Grading (pure: no I/O, deterministic for a given probe object)
// ---------------------------------------------------------------------------

const DEDUCTIONS = { critical: 25, high: 12, medium: 6, low: 3 };

function gradeBand(score) {
  if (score >= 90) return 'A';
  if (score >= 75) return 'B';
  if (score >= 60) return 'C';
  if (score >= 40) return 'D';
  return 'F';
}

function isPqGroup(group) {
  if (!group) return false;
  const g = String(group).toUpperCase();
  // ML-KEM hybrids and standalone: X25519MLKEM768, MLKEM768, ML-KEM-768,
  // SecP256r1MLKEM768, and the pre-standard Kyber hybrids.
  return g.includes('MLKEM') || g.includes('ML-KEM') || g.includes('KYBER');
}

function isPqSignature(sig) {
  if (!sig) return false;
  const s = String(sig).toUpperCase();
  return s.includes('MLDSA') || s.includes('ML-DSA') || s.includes('DILITHIUM')
    || s.includes('FALCON') || s.includes('SLHDSA') || s.includes('SLH-DSA')
    || s.includes('SPHINCS');
}

function gradePqc(probe) {
  const findings = [];
  const add = (id, severity, message, fix) => findings.push({ id, severity, message, fix });
  const p = probe || {};
  const cert = p.cert || {};

  // --- Key exchange ---------------------------------------------------------
  const group = p.keyExchangeGroup || null;
  let kexVerdict;
  if (group && isPqGroup(group)) {
    kexVerdict = `post-quantum hybrid (${group})`;
  } else if (group) {
    kexVerdict = `classical only (${group})`;
    add('PQC_KEX_CLASSICAL', 'high',
      `Key exchange uses the classical group ${group}, which a cryptographically relevant quantum computer can break. NIST IR 8547 deprecates classical key establishment after 2030 and disallows it after 2035.`,
      'Enable a post-quantum hybrid key exchange such as X25519MLKEM768 (ML-KEM, FIPS 203) in the TLS stack; CNSA 2.0 and the EU roadmap both target hybrid ML-KEM for TLS well before 2030.');
    add('PQC_KEX_HNDL', 'high',
      'Traffic protected by classical key exchange can be recorded today and decrypted later once a quantum computer exists (harvest now, decrypt later), so long-lived confidentiality is already at risk.',
      'Prioritise ML-KEM hybrid key exchange for any service whose data must stay confidential for years; inventory flows by required confidentiality lifetime.');
  } else {
    kexVerdict = 'unverified (negotiated group could not be determined)';
    add('PQC_KEX_UNVERIFIED', 'high',
      'The negotiated key-exchange group could not be verified, so no post-quantum credit is given. An unverified group is never assumed to be post-quantum.',
      'Expose or probe the negotiated group (for example via a TLS stack that reports the ephemeral group, such as X25519MLKEM768) and re-run the probe.');
  }

  // --- Protocol ---------------------------------------------------------------
  const protocol = p.protocol || null;
  let protocolVerdict;
  if (!protocol) {
    protocolVerdict = 'unknown';
    add('PQC_PROTOCOL_UNKNOWN', 'critical',
      'No TLS protocol version was negotiated or reported; the endpoint may be running an obsolete stack or no TLS at all.',
      'Serve TLS 1.3 and verify the endpoint negotiates it.');
  } else if (/1\.3|1\.4/.test(protocol)) {
    protocolVerdict = `${protocol} (current)`;
  } else if (/1\.2/.test(protocol)) {
    protocolVerdict = `${protocol} only`;
    add('PQC_PROTOCOL_TLS12', 'medium',
      `The endpoint negotiated ${protocol} only. TLS 1.2 cannot carry the modern hybrid key-exchange groups as deployed for post-quantum migration and is on the deprecation track in NIST IR 8547 and CNSA 2.0 timelines.`,
      'Enable TLS 1.3 (keeping TLS 1.2 only as a temporary fallback) so ML-KEM hybrid groups can be negotiated.');
  } else {
    protocolVerdict = `${protocol} (obsolete)`;
    add('PQC_PROTOCOL_OBSOLETE', 'critical',
      `The endpoint negotiated ${protocol}, which is obsolete and broken by modern standards, let alone post-quantum readiness.`,
      'Disable TLS 1.1 and below (and SSLv3) and enable TLS 1.3.');
  }

  // --- Certificate signature --------------------------------------------------
  const sig = cert.signatureAlgorithm || null;
  let sigVerdict;
  if (sig && isPqSignature(sig)) {
    sigVerdict = `post-quantum (${sig})`;
  } else if (sig) {
    sigVerdict = `classical (${sig})`;
    add('PQC_SIG_CLASSICAL', 'low',
      `Certificate signature ${sig} is classical (RSA/ECDSA). That is expected today; post-quantum signatures (ML-DSA, FIPS 204) migrate on the slower track, with CNSA 2.0 calling for exclusive use of ML-DSA for software and firmware signing by 2030. Key exchange and signature readiness are graded separately: a PQ key exchange alone does not make this endpoint quantum-safe.`,
      'Track ML-DSA certificate support in your CA and TLS stack and plan signature migration after key exchange; do not claim quantum-safe status from key exchange alone.');
  } else {
    sigVerdict = 'unverified (signature algorithm not reported)';
    add('PQC_SIG_UNVERIFIED', 'low',
      'The certificate signature algorithm could not be determined, so no post-quantum signature credit is given.',
      'Re-probe with a TLS stack that reports the certificate signature algorithm.');
  }

  // --- Certificate health -----------------------------------------------------
  const expired = cert.expired === true || (typeof cert.daysRemaining === 'number' && cert.daysRemaining < 0);
  if (expired) {
    add('PQC_CERT_EXPIRED', 'critical',
      'The certificate has expired. Clients will reject the connection today, before any post-quantum consideration.',
      'Renew the certificate immediately and automate renewal.');
  }
  if (cert.selfSigned === true) {
    add('PQC_CERT_SELF_SIGNED', 'high',
      'The certificate appears to be self-signed (subject equals issuer), so no public trust chain exists for clients to verify.',
      'Use a certificate issued by a trusted CA (for example a public ACME CA) instead of a self-signed certificate.');
  }
  const keyBits = typeof cert.keyBits === 'number' ? cert.keyBits
    : (typeof cert.bits === 'number' ? cert.bits : null);
  const keyType = cert.keyType ? String(cert.keyType).toUpperCase() : null;
  const sigUpper = sig ? String(sig).toUpperCase() : '';
  const isRsa = keyType === 'RSA' || sigUpper.includes('RSA');
  if (isRsa && keyBits != null && keyBits < 2048) {
    add('PQC_CERT_WEAK_KEY', 'high',
      `The RSA key is only ${keyBits} bits, below the 2048-bit minimum expected today.`,
      'Reissue the certificate with at least a 2048-bit RSA key (3072-bit preferred) or an ECDSA P-256 or stronger key.');
  }
  const sigNorm = sigUpper.replace(/-/g, '');
  if (sigNorm.includes('SHA1') || sigNorm.includes('MD5') || sigNorm.includes('MD2')) {
    add('PQC_CERT_WEAK_SIGNATURE', 'critical',
      `The certificate signature uses a broken hash (${sig}). SHA-1 and MD5 signatures are forgeable and rejected by modern clients.`,
      'Reissue the certificate with a SHA-256 or stronger signature (or an ML-DSA signature where supported).');
  }

  // --- Score ------------------------------------------------------------------
  let score = 100;
  for (const f of findings) score -= DEDUCTIONS[f.severity] || 0;
  if (score < 0) score = 0;
  const grade = gradeBand(score);

  const pqReady = group && isPqGroup(group) && sig && isPqSignature(sig) && !findings.some((f) => f.severity === 'critical');
  const summary = `Key exchange: ${kexVerdict}. Certificate signature: ${sigVerdict}. Protocol: ${protocolVerdict}. `
    + (pqReady
      ? 'Both key exchange and signature use post-quantum algorithms; keep monitoring the NIST IR 8547 and CNSA 2.0 timelines.'
      : 'Not fully post-quantum ready: key exchange and certificate signature are graded separately, and a post-quantum key exchange alone does not make an endpoint quantum-safe.');

  const subScore = (ids) => {
    let s = 100;
    for (const f of findings) if (ids.some((pre) => f.id.startsWith(pre))) s -= DEDUCTIONS[f.severity] || 0;
    return Math.max(0, s);
  };
  const keyExchangeScore = subScore(['PQC_KEX', 'PQC_PROTOCOL']);
  const signatureScore = subScore(['PQC_SIG', 'PQC_CERT_WEAK_SIGNATURE']);
  return {
    grade, score, findings, summary,
    keyExchange: { grade: gradeBand(keyExchangeScore), score: keyExchangeScore, verdict: kexVerdict },
    signature: { grade: gradeBand(signatureScore), score: signatureScore, verdict: sigVerdict },
    protocol: protocolVerdict,
  };
}

// ---------------------------------------------------------------------------
// N-23: multi-sample combining. A target's server pool can answer differently
// per connection (Session 3: example.com graded B 85 via TLS 1.3/ECDSA and
// 2/100 via TLS 1.2/RSA on the same day). One connection is not the target's
// whole truth: grade conservatively from the WEAKEST observed sample and
// surface the variance instead of silently presenting one probe as final.
// ---------------------------------------------------------------------------
function probeFields(p) {
  const cert = (p && p.cert) || {};
  return {
    protocol: (p && p.protocol) || null,
    keyExchangeGroup: (p && p.keyExchangeGroup) || null,
    signatureAlgorithm: cert.signatureAlgorithm || null,
  };
}
function combineProbes(probes) {
  const list = (probes || []).filter(Boolean);
  if (!list.length) return null;
  const gradedList = list.map((p) => ({ probe: p, fields: probeFields(p), graded: gradePqc(p) }));
  const fieldNames = ['protocol', 'keyExchangeGroup', 'signatureAlgorithm'];
  const varianceFields = fieldNames.filter((f) => new Set(gradedList.map((g) => String(g.fields[f]))).size > 1);
  const variance = varianceFields.length > 0;
  // Weakest first: lowest overall score, then lowest key-exchange, then signature.
  const sorted = [...gradedList].sort((a, b) =>
    (a.graded.score - b.graded.score) ||
    (a.graded.keyExchange.score - b.graded.keyExchange.score) ||
    (a.graded.signature.score - b.graded.signature.score));
  const weakest = sorted[0];
  const samples = gradedList.map((g) => ({
    protocol: g.fields.protocol, keyExchangeGroup: g.fields.keyExchangeGroup,
    signatureAlgorithm: g.fields.signatureAlgorithm,
    grade: g.graded.grade, score: g.graded.score, probedAt: g.probe.probedAt || null,
  }));
  return {
    graded: weakest.graded, probe: weakest.probe, variance, varianceFields, samples,
    sampleCount: list.length,
    varianceNote: variance
      ? `Variance detected across ${list.length} probes: ${varianceFields.join(', ')} differed between connections. The grade shown is the weakest observed configuration, not a single connection.`
      : null,
  };
}

module.exports = { probeTls, gradePqc, combineProbes, probeFields };
