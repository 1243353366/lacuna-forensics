# Research

Every source below was checked against the source or a faithful summary
during development. What each supports, and its limits, are stated.
Anything not verified is excluded or labelled unverified.

## Verified sources

### NIST SP 800-86, *Guide to Integrating Forensic Techniques into Incident Response* (2006)
- Supports: forensic process as collection, examination, analysis, reporting;
  preserving integrity and chain of custody; the guide is practical IT
  guidance, explicitly not an all-inclusive step-by-step guide and not
  legal advice.
- Limits: published August/September 2006; predates modern cloud/SaaS
  logging. Lacuna borrows the discipline, not compliance.
- https://csrc.nist.gov/pubs/sp/800/86/final (CSRC listing verified)

### NIST SP 800-92, *Guide to Computer Security Log Management* (2006)
- Supports: log management infrastructure and processes; retention,
  rotation, and preservation are distinct operations — which is why an
  absence can be ordinary (rotated/expired) rather than sinister.
- Limits: 2006 guidance; a Rev. 1 draft exists (2023) and is draft, not
  final. Retention examples are starting points, not requirements.
- https://www.nist.gov/publications/guide-computer-security-log-management

### ISO/IEC 27037:2012, guidelines for identification, collection, acquisition and preservation of digital evidence
- Supports: four initial-handling processes; chain of custody as a
  continuous documented record of who held evidence, what they did, when;
  acquisition with hash verification; auditability/repeatability.
- Limits: guidelines for initial handling only; analysis and reporting are
  outside its scope. Full text is paywalled; claims here are limited to
  scope/process descriptions verified via UNODC and secondary summaries.
- https://sherloc.unodc.org/cld/fr/education/tertiary/cybercrime/module-4/key-issues/standards-and-best-practices-for-digital-forensics.html

### RFC 3161, *Internet X.509 Public Key Infrastructure Time-Stamp Protocol* (2001)
- Supports: a Time Stamping Authority can evidence that a datum existed
  before a particular time, timestamping a hash imprint, not the datum.
- Limits: proves existence-before-a-time under TSA trust; proves nothing
  about truth of content. Lacuna does not implement RFC 3161; it is the
  upgrade path for its local hash chain.
- https://www.rfc-editor.org/rfc/rfc3161.html (canonical RFC Editor text)

### Lamport (1978), *Time, Clocks, and the Ordering of Events in a Distributed System*
- Supports: "happened before" is only a partial ordering; sometimes it is
  impossible to say which of two events occurred first. Lacuna's interval
  timeline refuses fake total order for the same reason.
- Limits: logical clocks order causally, they do not measure real time.
- https://pages.cs.wisc.edu/~ra/Classes/739-sp20/papers/lamport-clocks.pdf

### Allen (1983), "Maintaining knowledge about temporal intervals," *Communications of the ACM* 26(11):832-843
- Supports: 13 exhaustive, mutually exclusive relations between proper
  time intervals (before, meets, overlaps, starts, during, finishes,
  equals, and inverses), a calculus for temporal reasoning.
- Limits: relations are qualitative; consistency of large constraint
  networks is hard in general. Lacuna uses interval disjointness only.
- https://doi.org/10.1145/182.358434 (primary paper, DOI verified)

### W3C PROV-DM, *The PROV Data Model*
- Supports: provenance as information about entities, activities, and
  agents involved in producing a thing, used to assess quality,
  reliability, trustworthiness; derivations of entities from entities.
- Limits: PROV describes provenance as asserted — an account, not absolute
  truth. Lacuna's chain inherits exactly that limit.
- https://www.w3.org/TR/prov-dm/ (W3C Recommendation, 30 April 2013)

### Vanini et al. (2024), "Was the clock correct?" *Forensic Science International: Digital Investigation* 49 (Suppl.): 301759
- Supports: recorded timestamps depend on internal system clocks; skew
  from tampering, drift, or malfunction means timestamps may not reflect
  when events occurred; time anchors can test clock correctness.
- Limits: two worked examples; a formalization proposal, not a validated
  product. DOI verified in the repository record: 10.1016/j.fsidi.2024.301759
- https://opus.bibliothek.uni-augsburg.de/opus4/frontdoor/deliver/index/docId/117548/file/117548.pdf

### Negative evidence / argument from silence
- Supports: absence is informative only when a record should have been
  present and a competent search would have found it; a negative finding
  (searched, found nothing) becomes negative evidence only with a reason
  the record was due. Patchy records make silence weak.
- Limits: the accessible summaries used are secondary/expository, not
  primary philosophy literature; Lacuna uses only the conservative core:
  no expectation, no inference.
- https://kleiobase.com/what-is/negative-evidence
- https://www.logicalfallacies.org/argumentum-ex-silentio.html

### Bayesian epistemology (Stanford Encyclopedia of Philosophy)
- Supports: evidence changes rational degrees of belief relative to
  competing hypotheses; a negative result counts against a hypothesis
  when it is less probable if the hypothesis is true.
- Limits: requires priors/likelihoods Lacuna does not have for real
  incidents — which is why conclusions use qualitative tiers, not
  invented probabilities.
- https://plato.stanford.edu/archIves/win2019/entries/epistemology-bayesian/index.html

## Excluded / unverified
- Claims about specific commercial timeline tools' accuracy: not verified
  from primary sources, excluded.
- Any claim that gap detection identifies intent or a culprit: no source
  supports it; the design forbids it.
