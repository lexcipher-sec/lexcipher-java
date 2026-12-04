# Security policy

lexcipher-java is a security control, so we treat any way around it as a vulnerability,
including:

- a denied algorithm, key size or parameter that a Java application can still use, through
  the JCA, Bouncy Castle (also when shaded) or any other path the agent documents as covered;
- a Java or Bouncy Castle algorithm name that maps to the wrong policy entry, or a part of a
  name (digest, cipher, KDF) that does not take part in the decision;
- a policy that loads although it is unsigned, expired, rolled back or corrupted;
- a failure mode where the application keeps using cryptography without a valid policy
  (fail-open);
- memory-safety bugs in the native library.

## Reporting

Please **do not open a public issue.** Use GitHub's private vulnerability reporting:
<https://github.com/lexcipher-sec/lexcipher-java/security/advisories/new>
(**Security → Report a vulnerability** on this repository).

Include the Java version and vendor, the Bouncy Castle version if any, the policy (or a
minimal one), and the steps to reproduce. We aim to acknowledge reports within 3 working
days and to agree on a disclosure date with you.

## Supported versions

The project is pre-release. Fixes go to `main`; only the latest release is supported.
