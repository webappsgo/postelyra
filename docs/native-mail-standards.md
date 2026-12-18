# Native Mail Platform Standards Research

This document tracks research for the proposed first-party mail platform. It
does not describe shipped behavior and does not override `AI.md`, `IDEA.md`,
or `SPEC.md`. RFC compliance remains unclaimed until the complete applicable
RFC set has been read, implementation decisions have been recorded, and
conformance evidence exists.

## Research method

Use the RFC Editor's current RFC Index and full RFC text as the authority for
RFC status, obsoletes/updates relationships, and normative requirements. Read
each selected RFC in full, including errata and normative references. Record
which MUST, MUST NOT, SHOULD, and MAY requirements apply to each implemented
role (sender, receiver, submission server, access server, or client). Use
protocol-specific primary documentation for non-RFC services such as ClamAV.

## Protocol coverage register and research backlog

Status terms are strict: **full-text reviewed** means this document records a
complete RFC text and errata review; **bounded review** means targeted
sections/relationships were checked but not the whole RFC; **pending** means
identified for review only. Inclusion in a row does not mean the RFC is
selected for implementation. Freeze each row's supported, excluded, and
optional extensions before implementation claims. Links point to RFC Editor
records/text; consult the current record for status, updates, obsoletes, and
errata before finalizing the profile.

| Scope | RFC/standards coverage to resolve | Current review status and decisions still needed |
|---|---|---|
| SMTP receiving, relay, queue, DSN | [RFC 5321](https://www.rfc-editor.org/rfc/rfc5321), [RFC 7504](https://www.rfc-editor.org/rfc/rfc7504), [RFC 7505](https://www.rfc-editor.org/rfc/rfc7505), [RFC 3461](https://www.rfc-editor.org/rfc/rfc3461), [RFC 3463](https://www.rfc-editor.org/rfc/rfc3463), [RFC 3464](https://www.rfc-editor.org/rfc/rfc3464), [RFC 5248](https://www.rfc-editor.org/rfc/rfc5248), [RFC 7372](https://www.rfc-editor.org/rfc/rfc7372), [RFC 2920](https://www.rfc-editor.org/rfc/rfc2920), [RFC 6152](https://www.rfc-editor.org/rfc/rfc6152), [RFC 6531](https://www.rfc-editor.org/rfc/rfc6531), [RFC 6533](https://www.rfc-editor.org/rfc/rfc6533), [RFC 6530](https://www.rfc-editor.org/rfc/rfc6530) | RFCs 5321, 7504, 7505, 3461, 3463, 3464, 5248, 7372, 2920, 6152, 6531, 6533, and 6530 are **full-text reviewed**. RFC 7372 updates RFC 7208 and registers authentication-specific enhanced status codes X.7.20–X.7.26; it does not require operators to disclose those local-policy decisions. IANA's current enhanced status registry was checked; RFC Editor Erratum 8207 for RFC 5248 remains **reported**, claiming X.5.3's associated basic status should be 452 rather than 451. RFC 6531 obsoletes RFC 5336; its current errata page has verified technical Erratum 7580 (clarifies that RFC 5321 address rules are extended, not replaced) and held technical Erratum 4996 (clarifies the non-ASCII range for `atext`). RFC 6533 obsoletes RFC 5337, updates RFCs 3461, 3464, 3798, and 6522, and has no matching RFC Editor errata. It requires SMTPUTF8+DSN servers to accept UTF-8 ORCPT and defines internationalized DSN/MDN media types. RFC 6530 obsoletes RFCs 4952, 5504, and 5825 and has no matching errata. It rejects in-transit address downgrading, requires capable relays to negotiate SMTPUTF8 or reject/return, and requires coordinated EAI support across transport, headers, and notifications. The product SMTP profile is recorded in IDEA.md: restricted unauthenticated inbound MX on port 25, no AUTH before TLS, authenticated submission with STARTTLS on 587 or implicit TLS on 465, and outbound MX delivery using opportunistic STARTTLS except where authenticated DANE/MTA-STS policy requires TLS. SMTP AUTH is never accepted on a cleartext connection; Tor/I2P mail requires account authentication. Remaining DSN/extension behavior, full TLS policy, RFC dependency and errata applicability, queue/retry conformance, and implementation evidence remain open. |
| SMTP message-size declaration | [RFC 1870](https://www.rfc-editor.org/rfc/rfc1870) and its current SMTP base [RFC 5321](https://www.rfc-editor.org/rfc/rfc5321) | RFC 1870 is **full-text reviewed**. It is STD 10, obsoletes RFC 1653, and had no RFC Editor errata entries on 2026-12-16. It defines EHLO `SIZE` advertisement and the `MAIL FROM SIZE` parameter, including byte-counting, temporary `452` storage failure, and fixed-limit `552` rejection. The Agent advertises a fixed maximum that reserves capacity for its required `Received` trace field; its test covers the advertised limit and pre-transfer rejection of an oversized declaration. Complete SMTP interoperability and implementation evidence remain open. |
| SMTP submission, AUTH, TLS | [RFC 6409](https://www.rfc-editor.org/rfc/rfc6409), [RFC 8314](https://www.rfc-editor.org/rfc/rfc8314), [RFC 4954](https://www.rfc-editor.org/rfc/rfc4954), [RFC 3207](https://www.rfc-editor.org/rfc/rfc3207), [RFC 4422](https://www.rfc-editor.org/rfc/rfc4422), [RFC 4616](https://www.rfc-editor.org/rfc/rfc4616), [RFC 5034](https://www.rfc-editor.org/rfc/rfc5034), [RFC 8997](https://www.rfc-editor.org/rfc/rfc8997), [RFC 8996](https://www.rfc-editor.org/rfc/rfc8996) | RFCs 6409, 8314, 4954, 3207, 4422, 4616, 5034, 8997, and 8996 are **full-text reviewed**. RFC 8997 updates RFC 8314: email submission and access use TLS 1.2 or later, and TLS 1.0/1.1 are deprecated. RFC 8996 prohibits negotiating TLS 1.0/1.1; TLS servers accept any `03xx` ClientHello record-layer version but do not negotiate either deprecated version. IDEA.md defines the product's port 25 MX, 465 implicit-TLS submission, and 587 STARTTLS submission roles. The detailed AUTH mechanisms, TLS identity/cipher profile, and conformance evidence remain open. |
| POP3/POP3S | [RFC 1939](https://www.rfc-editor.org/rfc/rfc1939), [RFC 2449](https://www.rfc-editor.org/rfc/rfc2449), [RFC 1957](https://www.rfc-editor.org/rfc/rfc1957), [RFC 5034](https://www.rfc-editor.org/rfc/rfc5034), [RFC 6186](https://www.rfc-editor.org/rfc/rfc6186), [RFC 2782](https://www.rfc-editor.org/rfc/rfc2782), [RFC 2595](https://www.rfc-editor.org/rfc/rfc2595), [RFC 8314](https://www.rfc-editor.org/rfc/rfc8314), [RFC 6856](https://www.rfc-editor.org/rfc/rfc6856), [RFC 8265](https://www.rfc-editor.org/rfc/rfc8265), [RFC 6857](https://www.rfc-editor.org/rfc/rfc6857), [RFC 6858](https://www.rfc-editor.org/rfc/rfc6858) | RFCs 1939, 2449, 6856, 5034, 1957, 6186, 2782, and 2595 are **full-text reviewed**. RFC 6856 obsoletes RFC 5721 and has no matching RFC Editor errata. It defines the POP3 `UTF8` mode, optional UTF-8 credentials via the `USER` argument to the `UTF8` capability, and `LANG`; when UTF-8 mode is not enabled, a server must not send non-ASCII message text as-is and must reject retrieval or supply a standards-defined surrogate. It prohibits `STLS` after successful `UTF8`. RFC 6857 and RFC 6858 define different legacy-client surrogate approaches; their review and errata are recorded below. RFC 6856 permits SASLprep or a Standards Track successor for credentials; RFC 8265 was reviewed as the current PRECIS successor framework, but its rules must not silently replace protocol-specific behavior without an explicit interoperability policy. RFC 1939 is STD 53 and is updated by RFCs 1957, 2449, 6186, and 8314; RFC 2449 updates RFC 1939. RFC 1957 is Informational and records observed client dependencies on UIDL, TOP, and a space after the status indicator; it does not make them protocol requirements. RFC 6186 updates RFCs 1939 and 3501 and defines SRV-based client discovery. RFC 2782 defines SRV priority and weight processing, obsoletes RFC 2052, and is updated by RFCs 6335 and 8553. Its errata include verified editorial erratum 6600, technical erratum 8120 held for document update, and rejected erratum 2984. RFC 2595 is updated by RFCs 4616, 7817, and 8314; its two errata (1076 technical, 3398 editorial) are held for document update. RFC 8314's full text is reviewed, but the selected listener profile and updated TLS policy still need to be finalized. Decide supported capabilities, UTF-8 mode and credential profile, deletion/UIDL semantics, AUTH/TLS transitions, discovery records, and listener policy. |
| IMAP/IMAPS | [RFC 9051](https://www.rfc-editor.org/rfc/rfc9051), [RFC 6186](https://www.rfc-editor.org/rfc/rfc6186), [RFC 2782](https://www.rfc-editor.org/rfc/rfc2782), [RFC 2595](https://www.rfc-editor.org/rfc/rfc2595), [RFC 8314](https://www.rfc-editor.org/rfc/rfc8314), [RFC 4314](https://www.rfc-editor.org/rfc/rfc4314), [RFC 4315](https://www.rfc-editor.org/rfc/rfc4315), [RFC 5256](https://www.rfc-editor.org/rfc/rfc5256), [RFC 7162](https://www.rfc-editor.org/rfc/rfc7162), [RFC 2087](https://www.rfc-editor.org/rfc/rfc2087), [RFC 2342](https://www.rfc-editor.org/rfc/rfc2342), [RFC 5258](https://www.rfc-editor.org/rfc/rfc5258), [RFC 5464](https://www.rfc-editor.org/rfc/rfc5464), [RFC 6154](https://www.rfc-editor.org/rfc/rfc6154), [RFC 6855](https://www.rfc-editor.org/rfc/rfc6855), [RFC 9755](https://www.rfc-editor.org/rfc/rfc9755), [RFC 8474](https://www.rfc-editor.org/rfc/rfc8474), [RFC 6857](https://www.rfc-editor.org/rfc/rfc6857), [RFC 6858](https://www.rfc-editor.org/rfc/rfc6858) | RFC 9051, RFC 9755, RFC 6186, RFC 2782, RFC 2595, RFC 5258, and RFC 6154 are **full-text reviewed**; RFC 5258 has no matching errata, obsoletes RFC 3348, and updates RFC 2193; RFC 6154 has rejected erratum 8601, which proposed an `Updates: 3501` header and was rejected because the RFC authors confirmed it does not update RFC 3501. RFC 9051 obsoletes RFC 3501 and includes the UTF-8 behavior described by RFC 6855; RFC 9755 obsoletes RFC 6855 and applies the UTF-8 extension to IMAP4rev1, while explicitly not extending IMAP4rev2. RFC 6855's verified technical Erratum 4029 is superseded by RFC 9755's added charset guidance. RFC 9755's verified technical Erratum 8697 corrects `message/rfc` to `message/rfc822` in Section 6. RFC 6857 and 6858 define post-delivery surrogates for legacy clients, but RFC 6858's IMAP size and response-code changes explicitly update RFC 3501; their compatibility with IMAP4rev2 and current client profiles remains to be checked. RFC 6186 defines SRV-based discovery and updates RFCs 1939 and 3501. RFC 2782 defines SRV priority and weight processing, obsoletes RFC 2052, and is updated by RFCs 6335 and 8553; its errata include verified editorial erratum 6600, technical erratum 8120 held for document update, and rejected erratum 2984. RFC 2595 is updated by RFCs 4616, 7817, and 8314; its two errata (1076 technical, 3398 editorial) are held for document update. RFC 8314's full text is reviewed, but the selected listener profile and updated TLS policy still need to be finalized. Other listed IMAP extensions remain pending, including RFC 5258 LIST-EXTENDED compatibility with RFC 9051 and RFC 7162 applicability against RFC 9051. Decide extension profile, ACL/delegation mapping, quotas, sort/thread, resynchronization, legacy-client behavior, object IDs, discovery, and TLS policy. |
| Email service discovery | [RFC 6186](https://www.rfc-editor.org/rfc/rfc6186), [RFC 2782](https://www.rfc-editor.org/rfc/rfc2782), [RFC 6335](https://www.rfc-editor.org/rfc/rfc6335), [RFC 8552](https://www.rfc-editor.org/rfc/rfc8552), [RFC 8553](https://www.rfc-editor.org/rfc/rfc8553), [RFC 7673](https://www.rfc-editor.org/rfc/rfc7673) | RFCs 6186, 2782, 6335, 8552, 8553, and 7673 are **full-text reviewed**; RFC 7673 has no matching errata. RFC 8553 is BCP 222 and updates RFCs 2782 and 6186, aligning SRV underscored protocol labels with the RFC 8552 IANA registry model; the global protocol label SHOULD be registered there and SRV wire behavior is unchanged. RFC 8552 requires public specifications that use underscored names to register the global name; it notes wildcard DNS answers can include underscored names outside their intended context. RFC 6335 requires SRV service labels to use valid service names and says they SHOULD be registered with IANA. The IANA Service Name and Port registry was checked on 2026-12-15 and contains `imap`, `imaps`, `pop3`, `pop3s`, and `submission` with their standard ports; the DNS registry contains SRV `_tcp` under RFC 2782. RFC 8552 errata include eight verified editorial reports (6551, 6772, 6777, 7064–7068) and one held editorial report (5665); RFCs 6186 and 8553 have no matching errata. RFC 6335 erratum 3814 is verified technical but DCCP-specific; erratum 4999 is held technical and concerns an unreachable port assignee, outside email discovery. The service-specific discovery profile remains open. |
| Sieve and ManageSieve | [RFC 5228](https://www.rfc-editor.org/rfc/rfc5228), [RFC 5804](https://www.rfc-editor.org/rfc/rfc5804), [RFC 5229](https://www.rfc-editor.org/rfc/rfc5229), [RFC 6785](https://www.rfc-editor.org/rfc/rfc6785), [RFC 9042](https://www.rfc-editor.org/rfc/rfc9042), [RFC 5230](https://www.rfc-editor.org/rfc/rfc5230), [RFC 5231](https://www.rfc-editor.org/rfc/rfc5231), [RFC 5232](https://www.rfc-editor.org/rfc/rfc5232), [RFC 5233](https://www.rfc-editor.org/rfc/rfc5233), [RFC 5235](https://www.rfc-editor.org/rfc/rfc5235), [RFC 5260](https://www.rfc-editor.org/rfc/rfc5260), [RFC 5429](https://www.rfc-editor.org/rfc/rfc5429), [RFC 5435](https://www.rfc-editor.org/rfc/rfc5435), [RFC 6068](https://www.rfc-editor.org/rfc/rfc6068), [RFC 8580](https://www.rfc-editor.org/rfc/rfc8580), [RFC 3834](https://www.rfc-editor.org/rfc/rfc3834), [RFC 8579](https://www.rfc-editor.org/rfc/rfc8579), [RFC 5703](https://www.rfc-editor.org/rfc/rfc5703), [RFC 6609](https://www.rfc-editor.org/rfc/rfc6609), [RFC 7352](https://www.rfc-editor.org/rfc/rfc7352), [RFC 5293](https://www.rfc-editor.org/rfc/rfc5293) | RFCs 5228, 5229, 5429, 5804, 6785, 9042, 5230, 5231, 5232, 5233, 5235, 5260, 5435, 5436, 3834, 6068, 8579, and 8580 are **full-text reviewed**; RFC 5228 erratum 5579 is verified editorial; RFC 5229 erratum 5015 is verified technical; RFC 5429 has held editorial erratum 5159 (correct `non-US-ACSII` to `non-US-ASCII`); RFCs 6785 and 9042 have no matching errata; RFC 5230 has verified technical errata 2035 and 6294; RFC 5231 has no matching errata and obsoletes RFC 3431; RFC 5232 has two verified editorial errata, 4952 and 4953, correcting its examples; RFC 5233 obsoletes RFC 3598 and has verified editorial erratum 3079 plus rejected editorial erratum 1331; RFC 5235 obsoletes RFC 3685 and has no matching errata; RFC 5260 has verified technical errata 1836 and 6349; RFCs 5435, 5436, and 8580 have no matching errata; RFC 3834 has verified technical erratum 223, correcting `>From` to `From`; RFC 6068 has verified technical erratum 7919 and editorial erratum 4020, three held errata (4706, 3265, 8588), and rejected erratum 3491; RFC 8579 has verified technical erratum 5877, correcting its final example from `:contains` to `:matches`; RFC 5435 is updated by RFC 8580, and RFC 5436 updates RFC 3834; RFC 8580 updates RFCs 5230 and 5435. RFC 5229 updates RFC 5228 and is itself updated by RFC 5173; RFCs 5429, 6785, and 9042 update RFC 5228. RFC 5804's errata page lists verified technical errata 2655 and 7825, verified editorial erratum 6345, and held technical erratum 2635. RFC 5435 requires the mailto notification method specified by RFC 5436; RFC 5436 uses the mailto URI scheme from RFC 2368, now obsoleted by RFC 6068. RFC 5429's dependencies, RFC 6785's current IMAP/metadata/Sieve profile, and RFC 9042's dependencies, the RFC 5435 update/dependency set, and RFC 6068's current IDNA and URI dependency profile require review; the remaining listed extensions are **pending** review and selection. Define the complete current extension set, ManageSieve behavior, registry capabilities, and conformance profile before implementation; follow the protocol findings below.
| MIME, message format, internationalized email | [RFC 5322](https://www.rfc-editor.org/rfc/rfc5322), [RFC 6854](https://www.rfc-editor.org/rfc/rfc6854), [RFC 2045](https://www.rfc-editor.org/rfc/rfc2045), [RFC 2046](https://www.rfc-editor.org/rfc/rfc2046), [RFC 2047](https://www.rfc-editor.org/rfc/rfc2047), [RFC 2049](https://www.rfc-editor.org/rfc/rfc2049), [RFC 2183](https://www.rfc-editor.org/rfc/rfc2183), [RFC 2231](https://www.rfc-editor.org/rfc/rfc2231), [RFC 6531](https://www.rfc-editor.org/rfc/rfc6531), [RFC 6532](https://www.rfc-editor.org/rfc/rfc6532), [RFC 6533](https://www.rfc-editor.org/rfc/rfc6533), [RFC 6530](https://www.rfc-editor.org/rfc/rfc6530) | RFCs 5322, 6854, 2045, 2046, 2047, 2049, 2183, 2231, 6531, 6532, 6533, and 6530 are **full-text reviewed**, including current errata records. RFC 5322 lists eight verified, ten held, and thirteen rejected errata; RFC 6854 has none; RFC 2045 has verified Errata 2586, 512, and 7120, held Erratum 3442, and rejected Erratum 3950; RFC 2046 has ten verified, two held, one reported, and one rejected erratum; RFC 2047 has two verified technical, three held, and one rejected erratum; RFC 2049 has one verified technical and one held editorial erratum; RFC 2183 has three verified errata and one reported technical erratum; RFC 2231 has five verified, one held, and one reported erratum; RFC 6531 has one verified technical and one held technical erratum; RFC 6532 has one verified editorial and one reported technical erratum; RFC 6533 and RFC 6530 have no matching errata. RFC 5322 obsoletes RFC 2822 and updates RFC 4021; RFC 6854 updates RFC 5322; RFC 2045 lists updates by RFCs 2184, 2231, 5335, and 6532; RFC 2046 obsoletes RFCs 1521, 1522, and 1590 and is updated by RFCs 2646, 3798, 5147, 6657, and 8098; RFC 2047 obsoletes RFCs 1521, 1522, and 1590 and is updated by RFCs 2184 and 2231; RFC 2049 obsoletes RFCs 1521, 1522, and 1590; RFC 2183 updates RFC 1806 and is updated by RFCs 2184 and 2231; RFC 2231 updates RFCs 2045, 2047, and 2183 and obsoletes RFC 2184; RFC 6531 obsoletes RFC 5336; RFC 6532 obsoletes RFC 5335 and updates RFC 2045; RFC 6533 obsoletes RFC 5337 and updates RFCs 3461, 3464, 3798, and 6522; RFC 6530 obsoletes RFCs 4952, 5504, and 5825. RFC 2183 Erratum 5330 remains reported and questions the token/quoted-string filename guidance; follow the grammar and updates rather than the proposed correction until resolved. RFC 2231 Errata 476, 477, 478, 590, and 7326 are verified; 477/478/7326 correct ABNF and 478 restores the RFC 2047 encoding component. Erratum 3269 is held and clarifies that parameter continuations must not alter critical boundary/charset values; reported Erratum 5701 questions regular parameter names with section syntax. Preserve interoperability and do not adopt proposed errata without status changes. RFC 2049 Erratum 3933 corrects a cross-reference; held Erratum 5470 clarifies that unknown transfer encodings apply to a MIME entity. RFC 6531 requires server support for and advertisement of 8BITMIME; its SMTPUTF8 semantics are documented in the SMTP section. RFC 6532 Erratum 3153 corrects a cross-reference; reported Erratum 6036 questions whether RFC 6532 also extends the RFC 2045 MIME `token` grammar. Do not treat that proposal as adopted. RFC 6533 is full-text reviewed; RFC 6530 is full-text reviewed. Parser/generator profile, MIME nesting and limits, attachment filenames, header encoding, downgrade behavior, SMTPUTF8 negotiation, and DSN internationalization and current message/global/DSN conformance remain open. |
| SPF, DKIM, DMARC, ARC, auth results | [RFC 7208](https://www.rfc-editor.org/rfc/rfc7208), [RFC 6376](https://www.rfc-editor.org/rfc/rfc6376), [RFC 8301](https://www.rfc-editor.org/rfc/rfc8301), [RFC 8463](https://www.rfc-editor.org/rfc/rfc8463), [RFC 8032](https://www.rfc-editor.org/rfc/rfc8032), [RFC 6234](https://www.rfc-editor.org/rfc/rfc6234), [RFC 4086](https://www.rfc-editor.org/rfc/rfc4086), [RFC 9989](https://www.rfc-editor.org/rfc/rfc9989), [RFC 9990](https://www.rfc-editor.org/rfc/rfc9990), [RFC 9991](https://www.rfc-editor.org/rfc/rfc9991), [RFC 8617](https://www.rfc-editor.org/rfc/rfc8617), [RFC 8601](https://www.rfc-editor.org/rfc/rfc8601) | RFCs 6376, 7208, 8301, 8463, 8601, and 8617 have full-text review sections below. RFC 8032's Ed25519 profile sections and security considerations were reviewed; the RFC is Informational and has six verified, four held-for-document-update, and one rejected erratum. RFC 7748 is also Informational; its full text and errata were reviewed (four verified, one held, four rejected). RFC 6234's SHA-256/SHA-512 algorithm and security sections and current errata were reviewed (one verified, two reported, one held); the RFC is Informational. RFC 4086 BCP randomness guidance and current errata were reviewed; RFC 4086 obsoletes RFC 1750 and has three verified, three held, and one rejected erratum. RFC 8301 has no matching errata; RFC 8463 has rejected technical Erratum 7930; RFC 8617 is Experimental and its two reported errata remain unverified. RFCs 6377 and 6652 have full-text findings below; RFC 6377 has verified Erratum 4127 and RFC 6652 has held Erratum 6579. RFCs 8553 and 8616, RFCs 9989–9991, their dependencies, and errata applicability remain open. Decide verifier/signing roles, algorithms/key rotation, alignment, policy application, report handling, and ARC trust. |
| DNS and outbound transport security | [RFC 4033](https://www.rfc-editor.org/rfc/rfc4033), [RFC 4034](https://www.rfc-editor.org/rfc/rfc4034), [RFC 4035](https://www.rfc-editor.org/rfc/rfc4035), [RFC 4470](https://www.rfc-editor.org/rfc/rfc4470), [RFC 6014](https://www.rfc-editor.org/rfc/rfc6014), [RFC 6840](https://www.rfc-editor.org/rfc/rfc6840), [RFC 6944](https://www.rfc-editor.org/rfc/rfc6944), [RFC 9077](https://www.rfc-editor.org/rfc/rfc9077), [RFC 9157](https://www.rfc-editor.org/rfc/rfc9157), [RFC 9364](https://www.rfc-editor.org/rfc/rfc9364), [RFC 9558](https://www.rfc-editor.org/rfc/rfc9558), [RFC 9824](https://www.rfc-editor.org/rfc/rfc9824), [RFC 9904](https://www.rfc-editor.org/rfc/rfc9904), [RFC 9905](https://www.rfc-editor.org/rfc/rfc9905), [RFC 9906](https://www.rfc-editor.org/rfc/rfc9906), [RFC 5155](https://www.rfc-editor.org/rfc/rfc5155), [RFC 8198](https://www.rfc-editor.org/rfc/rfc8198), [RFC 9276](https://www.rfc-editor.org/rfc/rfc9276), [RFC 6698](https://www.rfc-editor.org/rfc/rfc6698), [RFC 7671](https://www.rfc-editor.org/rfc/rfc7671), [RFC 7672](https://www.rfc-editor.org/rfc/rfc7672), [RFC 7673](https://www.rfc-editor.org/rfc/rfc7673), [RFC 8461](https://www.rfc-editor.org/rfc/rfc8461), [RFC 8460](https://www.rfc-editor.org/rfc/rfc8460) | RFCs 4033, 4034, 4035, 4470, 5155, 6014, 6840, 6944, 8198, 9077, 9157, 9276, 9364, 9558, 6698, 7671, 7672, 7673, 8460, 8461, 9824, 9904, 9905, and 9906 are **full-text reviewed**; the rest of this row remains **pending or bounded review** (details below). RFC 4033 is updated by RFCs 6014 and 6840. RFC 4034 is updated by RFCs 4470, 6014, 6840, 6944, 9077, 9824, and 9905. RFC 4035 is updated by RFCs 4470, 6014, 6840, 8198, 9077, 9520, and 9824. RFC 4470 updates RFCs 4034 and 4035. RFC 5155 is updated by RFCs 6840, 6944, 9077, 9157, 9276, and 9905. RFC 8198 updates RFC 4035 and is updated by RFC 9077. RFC 9077 updates RFCs 4034, 4035, 5155, and 8198. RFC 6840 is updated by RFC 8749. RFC 6014 is updated by RFC 9157. RFC 9157 is updated by RFC 9904, which obsoletes RFC 8624. Current algorithm guidance must use the live IANA registries and the SHA-1 and GOST deprecations in RFCs 9905 and 9906. Decide DNSSEC trust model, DANE/MTA-STS precedence, authenticated TLS failure behavior, policy caching/expiry, reporting, and DNS error/resource limits. |
| TLS base and email TLS policy | [RFC 8446](https://www.rfc-editor.org/rfc/rfc8446), [RFC 8996](https://www.rfc-editor.org/rfc/rfc8996), [RFC 9325](https://www.rfc-editor.org/rfc/rfc9325), [RFC 5280](https://www.rfc-editor.org/rfc/rfc5280), [RFC 9525](https://www.rfc-editor.org/rfc/rfc9525), [RFC 7301](https://www.rfc-editor.org/rfc/rfc7301), [RFC 8314](https://www.rfc-editor.org/rfc/rfc8314), [RFC 7817](https://www.rfc-editor.org/rfc/rfc7817), [RFC 8997](https://www.rfc-editor.org/rfc/rfc8997) | RFCs 8446, 5280, and 9525 are **full-text reviewed** for the HTTP proxy; RFC 8997 is **full-text reviewed** for its email TLS update; RFCs 8996 and 9325 are **full-text reviewed** for TLS deprecation and general secure-use guidance. RFC 7301 and the email-specific application of RFCs 8446, 8996, 8997, and 9325 remain **pending**. Define distinct per-listener implicit TLS/STARTTLS/plaintext rules, TLS floor/ciphers, certificate identity, revocation, and fallback policy. |
| Spam feedback and deterministic learning | [RFC 5965](https://www.rfc-editor.org/rfc/rfc5965), [RFC 6591](https://www.rfc-editor.org/rfc/rfc6591), [RFC 6651](https://www.rfc-editor.org/rfc/rfc6651), [RFC 6647](https://www.rfc-editor.org/rfc/rfc6647) | **Pending**. These describe report formats/guidance, not a learning algorithm. Specify deterministic explainable features, duplicate/poisoning protections, user/org training isolation, unlearning, retention, model versions, and operational failure behavior. |
| Malware scanning and quarantine | RFC-level protocol candidates include [RFC 3507](https://www.rfc-editor.org/rfc/rfc3507) (ICAP); ClamAV and other scanner interfaces require their versioned vendor primary documentation. | **Pending**. Decide whether ICAP is used or scanning is an internal API; define signature updates, quarantine, timeout/failure policy, and guarantee that failures never silently lose accepted mail. No RFC defines antivirus efficacy or signature lifecycle. |
| Groupware, calendar, contacts, mobile sync | [RFC 4918](https://www.rfc-editor.org/rfc/rfc4918), [RFC 4791](https://www.rfc-editor.org/rfc/rfc4791), [RFC 5545](https://www.rfc-editor.org/rfc/rfc5545), [RFC 5546](https://www.rfc-editor.org/rfc/rfc5546), [RFC 6047](https://www.rfc-editor.org/rfc/rfc6047), [RFC 6638](https://www.rfc-editor.org/rfc/rfc6638), [RFC 6350](https://www.rfc-editor.org/rfc/rfc6350), [RFC 6352](https://www.rfc-editor.org/rfc/rfc6352), [RFC 8620](https://www.rfc-editor.org/rfc/rfc8620), [RFC 8621](https://www.rfc-editor.org/rfc/rfc8621) | **Pending**. Evaluate WebDAV/CalDAV/CardDAV, iCalendar scheduling/iTIP/iMIP, vCard, and JMAP as separate profiles. ActiveSync, EWS, and MAPI are vendor-specific compatibility targets, not IETF RFC protocols; state required versions and licensing/interop constraints separately. Decide calendars, contacts, delegation, shared mailboxes, sync, identity, retention, discovery, and audit scope. |
| Migration/import compatibility | RFCs above define target wire formats where applicable; Postfix, Sendmail, Dovecot, Procmail, SpamAssassin/Rspamd, OpenDMARC/OpenDKIM, Postgrey, and ClamAV imports require vendor/project primary docs and fixtures. | **Pending**. A bounded review of Debian trixie's [`procmailrc(5)`](https://manpages.debian.org/trixie/procmail/procmailrc.5.en.html) confirms recipe conditions default to header matching and case-insensitive matching, while `D` requests case sensitivity. RFC 5228 full-text review confirms Sieve's `i;ascii-casemap` default and case-sensitive `i;octet` comparator. The preview covers the checked-in production-style Amavis alert, SpamAssassin status/flag/level, and subject recipes, including the operator warning that `[SPAM]` matches any listed character; broad source-format research and safe conversion rules for config, identities, credentials/keys, aliases, Sieve/Procmail rules, mailboxes/messages, training data, quarantine/state, dry-run, resumability, validation, cutover, and rollback remain pending. Imported shell actions must never execute. |
| HTTP(S) reverse proxy | [RFC 9110](https://www.rfc-editor.org/rfc/rfc9110), [RFC 9112](https://www.rfc-editor.org/rfc/rfc9112), [RFC 9113](https://www.rfc-editor.org/rfc/rfc9113), [RFC 7239](https://www.rfc-editor.org/rfc/rfc7239) | Bounded protocol reviews are recorded below; TLS dependencies are only partly reviewed. Finish dependency/errata and implementation conformance before claiming proxy conformance. |
| URI syntax and resolution | [RFC 3986](https://www.rfc-editor.org/rfc/rfc3986), [RFC 7405](https://www.rfc-editor.org/rfc/rfc7405), [RFC 5234](https://www.rfc-editor.org/rfc/rfc5234) | RFC 3986, 5234, and 7405 are **full-text reviewed**; RFC 3986's two verified, one reported, seven held, and eight rejected errata were cataloged. RFC 3986 findings below; current applicability of its reported/held errata and HTTP-specific request-target behavior remain open. |
| Grammar and normative language | [RFC 5234](https://www.rfc-editor.org/rfc/rfc5234), [RFC 7405](https://www.rfc-editor.org/rfc/rfc7405), [RFC 2119](https://www.rfc-editor.org/rfc/rfc2119), [RFC 8174](https://www.rfc-editor.org/rfc/rfc8174) | RFCs 5234, 7405, 2119, and 8174 are **full-text reviewed**. RFC 5234 errata: 2968 and 3076 are verified technical changes to the ABNF meta-grammar; held reports 2820, 2914, 6172, and 6173 are not adopted; six reports are rejected. RFC 7405 updates RFC 5234 and has one rejected erratum. See ABNF findings below; ABNF is notation, not a protocol conformance claim. |

## Initial enterprise groupware profile research

The product goal includes the Exchange-like groupware capabilities requested
in IDEA.md: shared mailboxes, delegation, address books, calendars, contacts,
mobile synchronization, identity, retention, discovery, audit, and
administrative controls. The following interoperable protocol layers are the
recommended standards-based profile; this is bounded research, not a completed
RFC conformance review or an implementation claim.

| Capability | Recommended protocol profile | Boundary and remaining review |
|---|---|---|
| Calendar access and data | CalDAV ([RFC 4791](https://www.rfc-editor.org/rfc/rfc4791)) over WebDAV Class 1 ([RFC 4918](https://www.rfc-editor.org/rfc/rfc4918)); iCalendar ([RFC 5545](https://www.rfc-editor.org/rfc/rfc5545)) | Review required reports, recurrence/time-zone behavior, conditional updates, validators, and every applicable update and erratum. WebDAV Class 2 locking is optional and must not be mistaken for a Class 1 requirement. |
| Calendar scheduling | CalDAV scheduling ([RFC 6638](https://www.rfc-editor.org/rfc/rfc6638)), iTIP ([RFC 5546](https://www.rfc-editor.org/rfc/rfc5546)), and iMIP email transport ([RFC 6047](https://www.rfc-editor.org/rfc/rfc6047)) | Specify organizer/attendee state transitions, authorization, replay behavior, scheduling inbox/outbox, and interaction with native SMTP delivery. |
| Contacts | CardDAV ([RFC 6352](https://www.rfc-editor.org/rfc/rfc6352)) over WebDAV Class 1 with vCard ([RFC 6350](https://www.rfc-editor.org/rfc/rfc6350)) | Choose supported vCard versions and a preservation policy for unknown properties before enabling transformations. |
| Incremental synchronization | WebDAV Sync ([RFC 6578](https://www.rfc-editor.org/rfc/rfc6578)) for CalDAV/CardDAV collections | Define token invalidation, reset, deletion, and authorization behavior; do not conflate WebDAV sync tokens with JMAP state. |
| Mail and contacts API | JMAP Core ([RFC 8620](https://www.rfc-editor.org/rfc/rfc8620)), Mail ([RFC 8621](https://www.rfc-editor.org/rfc/rfc8621)), and Contacts ([RFC 9610](https://www.rfc-editor.org/rfc/rfc9610)) with current applicable updates | Review current updates and capability-specific requirements. JMAP Core/Mail/Contacts do not define a JMAP Calendars transport. |
| Calendar/contact JSON models | JSCalendar ([RFC 8984](https://www.rfc-editor.org/rfc/rfc8984)) and JSContact ([RFC 9553](https://www.rfc-editor.org/rfc/rfc9553)) | These are data models, not substitutes for CalDAV/CardDAV transport. Define conversion rules and retain source properties when a mapping is not lossless. |
| Sharing and delegation | WebDAV ACL ([RFC 3744](https://www.rfc-editor.org/rfc/rfc3744)) as the candidate resource-authorization model, mapped consistently to webmail, CalDAV, CardDAV, and JMAP | Base CalDAV/CardDAV does not by itself define the product's complete tenant sharing and delegation policy. Define principal discovery, inheritance, revocation, audit, and cross-tenant denial before implementation. |

EWS, Exchange ActiveSync (including its calendar/contact extensions), and
MAPI/HTTP are separate versioned Microsoft compatibility targets, not RFC
conformance profiles. Their target versions, client interoperability,
licensing, and migration guarantees require separate review against current
Microsoft Open Specifications and product documentation. Do not infer these
targets from implementing CalDAV, CardDAV, JMAP, or iCalendar/vCard.

The RFC Editor records currently list verified errata for RFCs 4918, 4791,
5545, 5546, 6047, 6350, 6352, 8620, and 8984; the records checked for RFCs
6638, 8621, 9610, and 9670 listed no errata. These records must be reviewed
for applicability, along with updates and normative dependencies, before the
profile is frozen. The RFC 4918 example in the AI.md template that describes
“9 required methods” conflates WebDAV Class 1 behavior with optional Class 2
locking; that template contradiction is tracked in `TODO.SERVER.md`.

Conformance planning must include protocol discovery, conditional writes,
resource isolation, recurrence and time-zone fixtures, scheduling transitions,
vCard round trips, sync-token reset, JMAP batching/state changes, migration
round trips, concurrency, replay, parser fuzzing, and execution on all eight
server targets. Keep Microsoft compatibility suites separate from RFC suites.
The full RFC texts, applicable errata, dependency closure, exact product
profiles, and interoperability evidence remain open.

## POP3 and IMAP product profile research

IDEA.md now selects POP3 and IMAP mailbox access with standard ports: POP3
110, implicit-TLS POP3S 995, IMAP 143, and implicit-TLS IMAPS 993. Offer
STARTTLS on 110/143 and require TLS 1.2 or later before authentication;
refresh capabilities after TLS, validate service identity, and never send
credentials on cleartext. The selected IMAP profile is RFC 9051 IMAP4rev2
with RFC 3501 IMAP4rev1 compatibility. The selected POP3 profile is RFC 1939
with the UTF-8 mode in RFC 6856. RFC 6186 service discovery and JMAP
Core/Mail are also in scope. Advertise only capabilities actually implemented.

RFC 9755 replaces RFC 6855 for IMAP4rev1 and does not extend IMAP4rev2; its
verified Erratum 8697 changes the media type example from `message/rfc` to
`message/rfc822`. The reviewed RFC Editor records list RFC 1939 verified
errata 529 and 8627, held 1088, and rejected 4852; RFC 2595 has held errata
1076 and 3398; RFC 8314 has reported erratum 5326 with applicability
unresolved; RFC 6857 has verified 3955, reported 6573, and held 5419/6930;
RFC 9051 has verified 7323/8030/8863, reported 7246/7343/7518/7593/8001,
and held 6826/9240. Verified RFC 9051 Erratum 7323 affects `BADCHARSET`
response formatting. RFC 4314 has verified 127/828/831; RFC 7162 has verified
5055 and reported 8249; RFC 2342 has verified 8033; RFC 5464 has verified
1691/1692/2785/2786/3868 and rejected 3160; RFC 6154 has reported 5265/5581,
held 4422, and rejected 5431/8601. The records checked listed no errata for
RFCs 2449, 1957, 5034, 6186, 6856, 6858, 4315, 5256, 5258, and 8474.

This was bounded review of the current RFC Editor metadata and selected
protocol sections, not complete line-by-line closure. Extension compatibility
with IMAP4rev2, IMAP4rev1 fallback details, POP3 legacy downgrading under
RFCs 6857/6858, SASL mechanism and credential-preparation policy, SRV failure
and TLS-identity behavior, full normative dependencies, and client
interoperability tests remain open. Errata statuses must be rechecked when the
profiles are frozen.

## Spam, malware, and migration design research

This is bounded research from current first-party vendor documentation. It
does not mean these scanners, classifiers, or importers exist in Postelyra.

### Deterministic feedback learning

Spam decisions should be explainable and reproducible from the message
features, rule/model version, score components, and recorded disposition.
Feedback is an authenticated action on a message the submitting mailbox can
access. Deduplicate by tenant, mailbox, message, and label revision; a repeated
click contributes nothing, and correcting a label reverses the old
contribution before adding the new one. Keep training state tenant-isolated,
bound each mailbox's contribution, and do not train on uncertain or
classifier-generated labels. Retain encrypted features and feedback events
only for the configured period; mailbox deletion and retention policy must
support deterministic unlearning and model rebuilds. The Organization-level
aggregation quorum and behavior for a single-user Organization remain open
product decisions.

SpamAssassin documents Bayes thresholds, minimum sample counts, duplicate
recognition, and correcting a prior label by forgetting and relearning it.
Rspamd documents per-user classifiers, minimum learning counts, and balanced
autolearning. These are migration references, not defaults to adopt without
tenant-specific limits. See the [SpamAssassin configuration
guide](https://spamassassin.apache.org/full/4.0.x/doc/Mail_SpamAssassin_Conf.html),
[`sa-learn` documentation](https://spamassassin.apache.org/full/4.0.x/doc/sa-learn.html),
[Rspamd statistics configuration](https://docs.rspamd.com/configuration/statistic/),
and [Rspamd's default classifier configuration](https://github.com/rspamd/rspamd/blob/master/conf/statistic.conf).

### Malware scanning and failure handling

Scanner timeout, unavailable engine, stale signatures, unsupported content,
and resource-limit exhaustion must never be classified as clean. Before SMTP
acceptance, inability to durably queue the message is a retryable SMTP
failure. After acceptance, keep the message durably queued and deferred until
scanning can complete; quarantine detected malware with encryption,
authorization, provenance, and audited release. Stage signature updates,
validate them, and retain a last-known-good database. The maximum accepted
signature age and exact post-acceptance scanner failure policy still need
implementation decisions and tests.

ClamAV's documentation notes that its TCP daemon interface has no caller
authentication, so any eventual daemon socket must remain private and
access-controlled. Its upstream license and the project's `CGO_ENABLED=0`
build rule require a licensing and integration decision before selecting a
linked scanner engine. An external `clamd` dependency does not by itself meet
IDEA.md's first-party replacement goal. See [ClamAV scanning
documentation](https://docs.clamav.net/manual/Usage/Scanning.html), [signature
management](https://docs.clamav.net/manual/Usage/SignatureManagement.html),
and the [upstream license](https://github.com/Cisco-Talos/clamav/blob/main/COPYING.txt).

### Safe migration boundaries

| Source | Safe import direction | State that must be rebuilt or reviewed |
|---|---|---|
| SpamAssassin | Parse an explicitly supported static-rule/config subset; import supported allow/block maps. | Never execute Perl plugins or shell actions. Opaque Bayes databases are not portable classifier state; rebuild from authorized labeled examples. |
| Rspamd | Parse supported static rules, maps, scores, and allow/block lists. | Never load Lua or arbitrary code. Redis classifier state is not portable; rebuild from labeled examples. |
| Pyzor/Razor | Consider operator-maintained local allow/block policy only when semantics are clear. | Remote reputation services remain disabled; do not transmit message bodies or assume digest state is portable. |
| Amavis | Parse static policy and quarantine configuration. | Never execute embedded Perl or interpret unknown scan results as clean. Quarantined messages require encrypted, access-controlled import with provenance. |
| ClamAV | Import supported settings and validated custom signature sources. | Do not copy opaque compiled databases as portable state; use a supported signature update path. |
| Postgrey | Import supported timing and allowlist policy. | Its transient greylist database is not portable policy state; plan for a rebuild and document SMTP retry effects. |
| Dovecot and Procmail | Import mailbox/Sieve data through explicit formats and safe transformations. | Never execute imported Procmail recipes, shell commands, or plugins. Unsupported behavior stays in a resumable dry-run report. |

Official references reviewed for this bounded design include [Dovecot Sieve](https://doc.dovecot.org/main/core/plugins/sieve.html), [Procmail recipe syntax](https://www.procmail.org/procmailrc.html), [Amavis documentation](https://www.ijs.si/software/amavisd/amavisd-new-docs.html), [Pyzor documentation](https://pyzor.readthedocs.io/en/latest/), and [Postgrey source](https://github.com/schweikert/postgrey). Complete format/version review, licensing, import fixtures, resumability, cutover/rollback, security review, and eight-target conformance remain open.

## Full-text RFC 1870 Message Size Declaration review

[RFC 1870](https://www.rfc-editor.org/rfc/rfc1870) is Standards Track STD 10
and obsoletes RFC 1653. RFC 5321 cites it as a normative SMTP extension.
The complete RFC text was reviewed. The RFC Editor errata search returned no
entries on 2026-12-16.

RFC 1870 defines `SIZE` as an EHLO keyword with an optional decimal fixed
maximum and as an optional single `SIZE` parameter on `MAIL FROM`. The
parameter syntax is one through twenty decimal digits. The declared size
counts octets after the server's `354` response, including CRLF pairs, while
excluding the terminating DATA dot and dot-stuffing. A declared size above a
fixed maximum may be rejected with `552`; a temporary storage shortage may be
rejected with `452`. A successful `MAIL FROM` response does not guarantee that
the later transfer will succeed. If the server advertises `SIZE` without a
numeric fixed limit, it must check resources before accepting a declared
size, and should reserve enough stable storage where possible.

The Agent SMTP listener uses `go-smtp` v0.26.0's `SIZE` implementation and
advertises its fixed maximum. Because the Agent prepends a required `Received`
field, its advertised client-message limit reserves the maximum permitted
trace-field length within the 25 MiB stored-message cap. The regression test
checks the advertised maximum and verifies that an over-limit declaration is
rejected at `MAIL FROM`, before message transfer. The current test gate must
confirm these checks before this behavior is considered verified.

The direct RFC 1870 references include RFCs 821, 822, 1521, 1522, 1869, and
974. These older protocol references are superseded or updated by current
SMTP, message-format, MIME, and DNS standards already tracked in the register;
their dependency closure and the current SMTP extension registry remain open.

## Full-text POP3 interoperability review

[RFC 1957](https://www.rfc-editor.org/rfc/rfc1957) is Informational and
updates RFC 1939. It records deployment observations rather than defining a
new wire requirement: two older clients expected a space after `+OK`/`-ERR`
even though RFC 1939 does not require it, Netscape clients were observed to
require UIDL, and Eudora clients to require TOP. It also reports limited use
of APOP at the time. These are historical compatibility observations, not
current adoption measurements or normative requirements. The RFC has no
security analysis and points to RFC 1939 as its reference. The current RFC
Editor errata search returned no matching errata on 2026-12-15. Decide the
compatibility behavior from current client interoperability testing; do not
advertise optional POP3 capabilities until their complete specifications
and implementation conformance have been reviewed.

### Open research decisions and completion gate

1. Freeze supported roles, listeners, TLS mode, authentication, and extension
   advertisements for each service; publish a listener matrix including
   SMTP 25/465/587, POP3/POP3S, IMAP/IMAPS, Sieve/ManageSieve, and overlay
   listeners.
2. For each selected RFC, verify current RFC Editor status, obsoletes/updates,
   normative references, errata dispositions, IANA registries, and applicable
   MUST/SHOULD requirements. Record every excluded/unsupported extension with
   rationale and interoperability impact.
3. Read selected RFC full texts and applicable dependencies; preserve review
   evidence and implementation decisions in this register. Targeted research
   is explicitly not full review.
4. Design protocol conformance and interoperability tests, security tests,
   deterministic spam-learning tests, malware failure/quarantine tests,
   migration fixtures, load/performance checks, and all-eight-target checks.
5. Do not claim RFC compliance until the chosen profile has completed these
   reviews, implementation requirements, and passing conformance evidence.

## Bounded authentication and transport research

The following relationships and selected implementation constraints were
checked against RFC Editor records and RFC text. This is source discovery and
section-level research; it is not a complete full-text review or a conformance
claim.

| Area | Current RFC set and status | Findings and remaining review |
|---|---|---|
| SPF | [RFC 7208](https://www.rfc-editor.org/rfc/rfc7208.html) (Standards Track; obsoletes RFC 4408); [RFC 7372](https://www.rfc-editor.org/rfc/rfc7372.html), [RFC 8553](https://www.rfc-editor.org/rfc/rfc8553.html), and [RFC 8616](https://www.rfc-editor.org/rfc/rfc8616.html) update related status codes, DNS names, and internationalized-domain handling. | RFC 7208 full text, appendices, normative references, current RFC Editor record, and errata were reviewed on 2026-12-17; RFCs 7372 and 8553 were reviewed previously. The errata catalog listed verified 5436 and 6721; reported 4751, 4841, 5227, 5228, 5550, 5843, 6216, 6433, 6595, and 8596; held for document update 4001 and 4453; and rejected 4081, 4082, and 6432. Only verified errata are corrections; applicability of all entries still needs disposition. |
| DKIM | [RFC 6376](https://www.rfc-editor.org/rfc/rfc6376.html) (Internet Standard; obsoletes RFCs 4871 and 5672); [RFC 8301](https://www.rfc-editor.org/rfc/rfc8301.html), [RFC 8463](https://www.rfc-editor.org/rfc/rfc8463.html), [RFC 8553](https://www.rfc-editor.org/rfc/rfc8553.html), and [RFC 8616](https://www.rfc-editor.org/rfc/rfc8616.html) update it; [RFC 6651](https://www.rfc-editor.org/rfc/rfc6651.html) defines failure reporting; [RFC 6377](https://www.rfc-editor.org/rfc/rfc6377.html) is BCP usage guidance. | RFC 6376 full text and the RFC Editor errata catalog were reviewed on 2026-12-16. The catalog listed verified errata 3192, 4287, 4810, 4926, 5070, 5137, 5252, 5839, 6076, and 8998; reported errata 6674, 7001, and 9038; held errata 3017, 4875, 6254, and 6769; and rejected errata 3758, 3759, 5260, 5551, 5713, and 7862. RFC 8301 and its errata were reviewed on 2026-12-17; no matching errata were listed. It requires rsa-sha256, prohibits rsa-sha1, requires signer RSA keys of at least 1024 bits (2048 SHOULD), and requires verifiers to support 1024–4096-bit keys while rejecting keys below 1024 bits. RFC 8463 and its errata were reviewed on 2026-12-17; Erratum 7930 is rejected. It adds Ed25519-SHA256, which signers SHOULD and verifiers MUST implement. Apply current algorithm restrictions rather than RFC 6376-era defaults. A valid signature supports integrity for signed content under a signing domain; it does not establish that a message is safe or trusted. RFCs 8553 and 8616, their dependencies, errata applicability, and signing, verification, key lifecycle, and conformance remain open. |
| DMARC | [RFC 9989](https://www.rfc-editor.org/rfc/rfc9989.html) (Standards Track; obsoletes RFCs 7489 and 9091); [RFC 9990](https://www.rfc-editor.org/rfc/rfc9990.html) and [RFC 9991](https://www.rfc-editor.org/rfc/rfc9991.html) cover aggregate and failure reporting. | RFC 9989 is the current policy baseline. Evaluation combines SPF/DKIM results with identifier alignment; a published `p=reject` policy is not by itself a requirement to reject every message. The full RFC 9989/9990/9991 texts, normative dependencies, errata applicability, and reporting behavior remain open. |
| DNSSEC and DANE for SMTP | [RFCs 4033](https://www.rfc-editor.org/rfc/rfc4033.html), [4034](https://www.rfc-editor.org/rfc/rfc4034.html), [4035](https://www.rfc-editor.org/rfc/rfc4035.html), and [6840](https://www.rfc-editor.org/rfc/rfc6840.html); [RFC 6698](https://www.rfc-editor.org/rfc/rfc6698.html), [RFC 7671](https://www.rfc-editor.org/rfc/rfc7671.html), and [RFC 7672](https://www.rfc-editor.org/rfc/rfc7672.html). | RFCs 6698, 7671, and 7672 full texts and errata were reviewed. Preserve secure, insecure, bogus, indeterminate, and lookup-error states. RFC 7672 requires skipping a destination on relevant DNS errors; a secure usable TLSA set requires authenticated TLS, secure unusable data still requires encryption, and secure/insecure absence permits pre-DANE opportunistic TLS. A failed DANE handshake cannot downgrade. Verified erratum 5395 corrects RFC 4035 to RFC 4033; held erratum 6283 clarifies additional DANE-TA reference identifiers for MX/CNAME cases. |
| MTA-STS and TLS reporting | [RFC 8461](https://www.rfc-editor.org/rfc/rfc8461.html) and [RFC 8460](https://www.rfc-editor.org/rfc/rfc8460.html). | RFCs 8460 and 8461 full texts and errata catalogs were reviewed. MTA-STS and DANE are complementary mechanisms with different trust roots; MTA-STS MUST NOT override failed DANE validation. Enforced policy failures remain temporary until policy refresh is checked. TLS reports are operational telemetry, not sender authentication. Errata applicability, policy tests, and report processing remain open. |
| ARC and authentication results | [RFC 8617](https://www.rfc-editor.org/rfc/rfc8617.html) is Experimental; [RFC 8601](https://www.rfc-editor.org/rfc/rfc8601.html) (Standards Track) obsoletes RFC 7601. | RFCs 8601 and 8617 full texts, appendices, normative references, current RFC Editor records, and errata were reviewed on 2026-12-17. RFC 8601 has three reported technical errata (6026, 6027, 6790); RFC 8617 has two reported technical errata (7910, 8357); all remain unverified. ARC implementation, Authentication-Results parsing/production, trust policy, and conformance remain open. |
| Abuse feedback and greylisting | [RFC 5965](https://www.rfc-editor.org/rfc/rfc5965.html), [RFC 6651](https://www.rfc-editor.org/rfc/rfc6651.html), [RFC 6652](https://www.rfc-editor.org/rfc/rfc6652.html), and [RFC 6647](https://www.rfc-editor.org/rfc/rfc6647.html). | RFC 6652 is Standards Track, updates RFC 4408, and has held erratum 6579. RFC 9991 references it as one method for requesting SPF failure reports. Feedback is an untrusted operational input and needs validation, deduplication, privacy controls, and poisoning resistance. Greylisting is not an authentication mechanism and can delay legitimate mail. Report formats, retention, training boundaries, and operational failure behavior remain open. |

RFC Editor errata searches found entries of differing states for several of
these RFCs. The applicable effect of each entry has not been determined;
errata presence alone is not treated as an implementation change. The complete
current RFC set, full-text review, normative dependencies, and test vectors
remain open for every selected protocol.

### Full-text review: SPF (RFC 7208)

RFC 7208 defines SPF evaluation for the SMTP `HELO` and `MAIL FROM` identities;
it does not authenticate RFC 5322 `From`. Check `HELO` first when useful and
check `MAIL FROM` as specified, using `postmaster@HELO` for a null reverse-path.
The protocol result (`none`, `neutral`, `pass`, `fail`, `softfail`,
`temperror`, or `permerror`) must remain distinct from local disposition.
In particular, `neutral` is equivalent to no authorization assertion,
`softfail` alone should not cause rejection, and exceeding DNS limits must not
turn into success. Where evaluation happens after an Agent handoff, the server
must receive authenticated, integrity-protected original peer IP, HELO, and
envelope data; SMTP-time evaluation and acceptance/DSN consequences remain an
architecture conformance item.

The reviewed algorithm covers TXT-only SPF discovery, multiple-record
`permerror`, left-to-right mechanisms and qualifiers, `include`, `a`, `mx`,
`ptr`, `ip4`, `ip6`, `exists`, `all`, `redirect`, and `exp`. It specifies a
maximum of ten DNS-querying terms, a maximum of ten address records per MX
lookup, and recommends limiting void lookups to two. PTR and `%{p}` remain
protocol features despite the RFC's advice against publishing them. Macro
expansion, delimiter splitting, reversal, URL escaping, and domain limits must
follow the ABNF and algorithm; unknown modifiers are ignored. DNS timeout and
limit handling, syntax validation, query amplification controls, and the
20-second minimum evaluation-time guidance need explicit implementation and
conformance tests.

RFC 8616 requires converting U-label domains to A-labels before SPF DNS
processing, including macro-expanded names; SPF records and SMTP `HELO`
domains use A-labels. Non-ASCII local parts in `%{s}`/`%{l}` cannot match DNS
labels. Authentication results and `Received-SPF` must be generated and
sanitized within the receiver's trust boundary; SPF pass must not bypass spam,
malware, DKIM, or DMARC policy. RFC 7208 leaves disposition to local policy
and cautions against backscatter after acceptance. The precise Agent metadata
contract, evaluator behavior, result storage, local policy, full dependency
closure, errata applicability, and implementation conformance remain open.

### Full-text review: Authentication-Results (RFC 8601)

RFC 8601 is Standards Track and obsoletes RFC 7601. Its full text, including
ABNF, method/result definitions, IANA actions, security considerations,
appendices, and normative references, was reviewed with the RFC Editor record
and errata search on 2026-12-17. The errata page lists three reported,
unverified technical reports: 6026 (property-list grammar), 6027 (SPF
`smtp.mailfrom` examples), and 6790 (DKIM reference). They are not normative
corrections unless verified; retain the published ABNF and avoid the questioned
examples until the reports are resolved.

`Authentication-Results` reports assertions; its presence does not make them
valid. Trust depends on the producer, consumer, transfer path, and an explicit
administrative trust boundary. An ingress MTA MUST remove or obscure fields
claiming its own authserv-id unless they came directly from a trusted MTA; it
may strip all such fields at the border. A producer MUST prepend the field,
MUST NOT add results to an existing field, and SHOULD place it above its own
trace fields. Consumers SHOULD interpret fields only when specifically
configured for a trusted authserv-id; unknown methods, results, or property
types MUST NOT drive handling decisions. Unsupported versions cannot safely
be interpreted. Header order is useful trace evidence, not a standalone trust
proof.

SPF is reported as `spf` with `smtp.mailfrom` or `smtp.helo`, and only the
identity that yielded the result is included. Do not expose an SPF local-part
in the property unless the policy actually authenticates it. SPF authorization,
DKIM integrity, and SMTP AUTH identity are different assertions; a pass does
not establish message safety or reputation. Local policy may report an SPF
`policy` result, but disposition remains local. Where policy rejects at the
border, reject during SMTP rather than accepting and later generating a DSN to
a potentially forged sender. Parsing must tolerate malformed and oversized
untrusted fields; embedded `message/rfc822` instances are not current-message
results. The RFC explicitly treats `iprev` as weak and cautions against using
it as authentication. The authenticated Agent handoff metadata and the
server's forged-field scrubbing, trace ordering, bounded parser, trusted
authserv-id policy, and end-to-end conformance remain unimplemented/open.

### Full-text review: DKIM cryptographic algorithm and key usage (RFC 8301)

RFC 8301 is Standards Track and updates RFC 6376 §§3.3 and 3.3.3. Its full
text, including requirements, security considerations, IANA action, and
references, and the current RFC Editor errata search were reviewed on
2026-12-17; no matching errata were listed. Signers MUST use `rsa-sha256`,
and verifiers MUST support it. `rsa-sha1` MUST NOT be used to sign or verify;
signatures with historic algorithms fail evaluation. Signers MUST use RSA
keys of at least 1024 bits and SHOULD use at least 2048 bits. Verifiers MUST
validate 1024–4096-bit keys, MAY support larger keys, and MUST reject keys
below 1024 bits. The RFC leaves verifier acceptability policy for key length
to local policy. A 2048-bit signing default is a sensible product decision,
subject to DNS TXT size and interoperability tests; it is not an RFC MUST.

The signing and verification algorithms, key generation/storage/rotation,
DNS publication and rollover, key-size policy, legacy-signature disposition,
and conformance remain unimplemented. Review RFC 8017's relevant RSA
requirements and confirm the current DKIM algorithm registry before selecting
any additional algorithm. RFC 8301's
references to RFCs 2119, 6376, 8017, and 8174, and the complete DKIM
dependency and errata applicability analysis, remain open.

### Full-text review: Ed25519-SHA256 for DKIM (RFC 8463)

RFC 8463 is Standards Track and updates RFC 6376's algorithm and key syntax.
Its full text, including algorithm, ABNF changes, transition guidance, security
considerations, IANA action, example, and references, and the RFC Editor
errata record were reviewed on 2026-12-17. Erratum 7930 is a rejected
technical report: the RFC Editor notes that the RFC example is correct and
the reported calculation deviated from DKIM's algorithm. Ed25519-SHA256 hashes
the RFC 6376 DKIM input using SHA-256, then applies PureEdDSA Ed25519 as
specified by RFC 8032 §5.1. Signers SHOULD implement the algorithm and
verifiers MUST implement it. The signature algorithm tag is
`a=ed25519-sha256`; the DNS key record uses `k=ed25519` and a base64-encoded
256-bit public key (44 octets). For backward compatibility, signers may emit
both RSA-SHA256 and Ed25519-SHA256 signatures, using different selectors.

RFC 8463 does not supersede RFC 8301's RSA-SHA256 signer requirement; dual
signing is the documented transition path. The RFC 8032 implementation and
security guidance, DKIM canonicalization and key handling, DNS key lifecycle,
algorithm negotiation/fallback, and interoperability/conformance remain open.
The native profile must support Ed25519 verification and must decide whether
to enable Ed25519 signing, including dual-signature behavior and selector
rollover. Its normative references include RFCs 2119, 5234, 6376, 8017, 8032,
and 8174; RFC 8032 and its cryptographic dependency closure need review.

#### Ed25519 implementation dependency: RFC 8032

RFC 8032 is an IRTF Informational RFC, not an Internet Standards Track
specification. The Ed25519-specific algorithm, parameterization, encoding,
key-generation, signing, verification, test-vector, and security sections were
reviewed on 2026-12-17. RFC Editor errata show six verified (5519, 5930,
5968, 6348, 6851, 8197), four held for document update (5758, 5759, 6306,
7031), and one rejected (5757). Their applicability to a selected library and
test suite remains to be checked. RFC 8463 selects Ed25519, not Ed25519ctx or
Ed25519ph: use the empty context and pure Ed25519 variant, with the DKIM
protocol's own SHA-256 message hash as defined in RFC 8463. Ed25519 uses
32-octet private seeds/public keys and 64-octet signatures. Verification must
reject undecodable points and scalars `S >= L`; implementations must avoid
data-dependent private-key operations. Key generation requires secure random
input even though signatures are deterministic. Do not process a message as
trusted before signature verification; verification needs the complete
message or enough data to reconstruct it. RFC 8032's Ed448 profile and its
full cryptographic dependency closure are outside this selected DKIM profile
and remain unreviewed; RFC 4086 still needs review for key-generation
randomness requirements.

#### Ed25519 curve dependency: RFC 7748

RFC 7748 is an IRTF Informational RFC, not an Internet Standards Track
specification. Its full text and current RFC Editor errata record were
reviewed on 2026-12-17. The record lists verified errata 4730, 5028, 7095,
and 7625; held erratum 7096; and rejected errata 5568, 5651, 7824, and 7879.
Erratum 4730 changes the Montgomery base-point `V(P)` sign so its map agrees
with the Ed25519 base point; RFC 8032 §5.1 supplies the Edwards coordinates
used by Ed25519. Erratum 5028 is an X448 test-vector label, 7095 corrects
Appendix A's Montgomery-curve notation, 7625 clarifies XOR in the X25519/X448
ladder pseudocode, and held erratum 7096 concerns Appendix A Sage code. Those
do not change RFC 8032's Ed25519 signing parameters; the rejected reports do
not change the published text. RFC 7748 defines `edwards25519` as
birationally equivalent to Curve25519 over `p = 2^255 - 19`, with
`d = -121665/121666`, prime subgroup
order `2^252 + 27742317777372353535851937790883648493`, cofactor 8, and the
base point coordinates reproduced in RFC 8032 §5.1. This is the curve
definition used by Ed25519. RFC 7748's X25519 Diffie-Hellman wire operation is
not the Ed25519 signature algorithm; do not substitute X25519 for Ed25519 or
apply its input-masking rules to Ed25519 point encodings. The curve targets
approximately 128-bit classical security; the RFC notes sufficiently capable
quantum computers break it. The Ed25519 mapping, scalar operations, and
constant-time behavior must follow RFC 8032 and the selected cryptographic
library's current requirements.

#### SHA-2 algorithm dependency: RFC 6234

RFC 6234 is an Informational RFC; it obsoletes RFC 4634 and updates RFC 3174.
Its SHA-256/SHA-512 algorithm and security sections and current RFC Editor
errata record were reviewed on 2026-12-17. The record lists verified
editorial erratum 5179, reported editorial errata 5240 and 6523, and held
editorial erratum 5238. Erratum 5179 corrects a sample-code comment from RFC
4869 to RFC 5869; 5240 discusses SHA-224 initialization; 6523 proposes an
indentation correction in the SHA-512 procedure; and 5238 corrects the case
of a variable in the general rotate-left notation. None is a verified change
to the SHA-256 or SHA-512 algorithm. The RFC's C sample code is not the
selected implementation; use a maintained platform cryptographic library
and test it against current known-answer vectors.

SHA-256 accepts messages shorter than 2^64 bits, processes 512-bit blocks,
and produces a 256-bit digest. SHA-512 accepts messages shorter than 2^128
bits, processes 1024-bit blocks, and produces a 512-bit digest. RFC 6376's
DKIM `rsa-sha256` hashes the canonicalized message inputs with SHA-256;
RFC 8463's Ed25519-SHA256 profile also uses SHA-256 for DKIM input, while
PureEdDSA Ed25519 internally uses SHA-512 as defined in RFC 8032. RFC 6234
only points to RFCs 2104 and 5869 for HMAC and HKDF; those definitions must
be reviewed separately if used. RFC 6234 cites FIPS 180-3; NIST's [FIPS 180-4 page](https://csrc.nist.gov/pubs/fips/180-4/upd1/final)
(published August 2015) has a March 2023 planning note that NIST
will revise it. Confirm the revision status and applicable FIPS errata before
locking the native crypto profile. The selected SHA library, algorithm
policy, error handling, and conformance vectors remain to be verified.

#### Cryptographic randomness dependency: RFC 4086

RFC 4086 is Best Current Practice 106; the current RFC Index lists it as
obsoleting RFC 1750, with no update relationship. The randomness guidance,
cryptographically strong sequence discussion, key-strength examples, and
current RFC Editor errata record were reviewed on 2026-12-17. Errata are
4960 (verified technical; corrects historical brute-force estimates), 5386
(verified editorial; fixes a reference date), and 8625 (verified editorial;
corrects a typo); 3105 (held technical; concerns an unused Blum Blum Shub
claim), 3426 and 3427 (held editorial); and 3106 (rejected technical; proposes
removing an unrelated de-skewing section). None changes the selected
Ed25519 key-generation requirements. RFC 4086 warns that statistical tests,
clock values, serial numbers, or complex transformations of a low-entropy seed
do not make it unpredictable. Use the platform cryptographic random source
for key seeds and secret values; do not build a project PRNG or infer entropy
from its output length. Fail key generation closed if the platform source
fails. The RFC's historical `/dev/random`, Windows API, and hardware-source
examples are not a current cross-platform implementation profile. Verify the
selected runtime's CSPRNG behavior on all eight targets, including startup and
failure handling, before claiming cross-platform conformance.

### Full-text review: Authenticated Received Chain (RFC 8617)

RFC 8617 is Experimental, not an Internet Standards Track specification. Its
full text, protocol and validation algorithms, privacy/security sections,
IANA actions, experimental considerations, examples, normative references, and
current RFC Editor record and errata search were reviewed on 2026-12-17. Two
technical errata are reported but unverified: 7910 questions the AMS grammar's
`CFWS` versus `FWS`, and 8357 asks for an SMTP RFC citation in Section 5.2.2.
Neither report changes the published requirements unless verified.

An ARC set consists of an AAR, AMS, and AS with the same instance; for a given
instance and signing algorithm there must be exactly one of each. Instances
start at 1, increase contiguously, and are limited to 50. Multiple-signing-
algorithm handling is a separate extension. AAR carries the combined local
Authentication-Results payload. AMS follows DKIM with ARC
differences: no `v` tag, the instance tag replaces `i`, Authentication-Results
and ARC fields must be excluded from its signed-header list, and existing
DKIM-Signature fields should be included. Apply message modifications before
sealing. AS signs ARC-set fields in increasing instance order and, per set,
AAR, AMS, then AS; it has no body hash, uses relaxed header canonicalization,
and permits only the specified tags. A failed chain may only be sealed over
the new set, and a broken chain cannot be restarted or continued.

Validation fails for more than 50 sets, duplicate/missing fields, noncontiguous
instances, or invalid `cv` ordering (`none` for instance 1, `pass` thereafter).
The newest AMS and every AS are validated; older AMS checks are optional and
produce `oldest-pass`. Any validation error, including DNS errors, is a
permanent ARC `fail`; the message must then be treated as if no ARC existed.
SMTP rejection with 5.7.29 or 5.7.26 is optional. ARC pass can inform local
DMARC policy only when the operator trusts the sealing ADMD; ARC does not
define that trust framework or assert message safety. ARC keys can require up
to two DNS queries per set, plus redirection, so caching and bounded work are
needed. ARC exposes handler domains and origin IPs and increases header size.

The RFC's normative set includes RFCs 2119, 5234, 5322, 5598, 6376, 6377,
6532, 7208, 7405, 8174, 8601, and 8616. Many have separate full-text records
in this document; current cryptographic restrictions, EAI behavior, DNS
handling, and the DMARC baseline must use their current specifications and
updates. RFC 8617's references to RFC 7489 are historical context; current
DMARC behavior follows RFCs 9989–9991. No ARC implementation or conformance is
claimed. Signing, verification, key management, trusted-sealer policy,
DMARC interaction, parser limits, and operational evidence remain open.

## Agent ingress design and initial SMTP findings

The native Agent has exactly two modes: `satellite` (default) and `backup`.
Both are SMTP ingress and store-and-forward roles for assigned verified
domains. Backup accepts public SMTP; Satellite accepts RFC1918 IPv4 and IPv6
ULA sources by default, plus explicitly configured trusted IPs/CIDRs. The
Agent does not validate recipients, scan content, set application headers,
sign, perform outbound relay, or deliver to mailboxes; it prepends only the
required `Received` trace field and forwards complete SMTP messages and
envelopes to the active server/cluster processing node. The Agent commits
the message and envelope to its durable spool before replying `250` after
end-of-data and retains the entry until the server/cluster durably accepts
the message or accepts a server-owned permanent-failure/DSN handoff. The
server/cluster owns final delivery and DSN generation. Forwarding uses
at-least-once delivery with immutable Agent and queue IDs. The server/cluster
deduplicates by that pair and acknowledges only after durable processing-queue
acceptance or durable commitment of a permanent-failure disposition and DSN
job. Duplicate handoffs return the existing disposition. Agents attempt
forwarding immediately after acceptance and when a new active primary is
available. After a transient failure, the normal retry interval is no shorter
than RFC 5321's 30-minute guidance; configurable bounded exponential backoff
and jitter apply, and accepted mail does not expire. A full durable spool
rejects new SMTP transactions before `250`. Cluster acknowledgement
durability, fencing, promotion, split-brain prevention, and failback still
require implementation and failure-injection verification.

IDEA.md now assigns Agent forwarding authentication to distinct SMTP roles:
the verified trusted-IP path uses ordinary, recipient-restricted MX delivery
on port 25 without AUTH; when source verification fails, the Agent uses its
per-Agent credential on the port 587 submission listener only after STARTTLS.
The control-plane Bearer token is not an SMTP credential. Public MX on port
25 never accepts AUTH, and no path may relay to an unassigned recipient.
RFC 6409 defines the submission role, RFC 3207 says STARTTLS must not be
required on port 25, and RFCs 8314/8996/8997 define current submission TLS
requirements. This resolves the Agent port ambiguity; TLS identity, AUTH
mechanisms, credential lifecycle, and server-side Agent identity checks still
need full profile review and conformance tests.

The full text of RFC 5321 and its appendices has now been reviewed. The
minimum SMTP receiver command set includes EHLO, HELO, MAIL, RCPT, DATA, RSET,
NOOP, QUIT, and VRFY; an SMTP service must accept `Postmaster` at served
domains and the unqualified `Postmaster` form. If VRFY is disabled for
security, the server returns `252` rather than implying verification. EXPN
should be supported, with authenticated-only access an explicitly permitted
privacy control. A receiver must buffer at least 100 recipients, accept
message content of at least 64 KiB, and honor the command, path, reply, and
line length limits; SIZE and 8BITMIME are SHOULD-level server extensions.
SMTP transactions are strict state machines, use CRLF framing and dot
transparency, and return one reply per command. A 2yz after DATA transfers
delivery responsibility; temporary and permanent post-acceptance failures
must not be converted to SMTP client retries. Delivery notifications use a
null reverse path. Retry parameters are configurable; retry intervals
SHOULD generally be at least 30 minutes and give-up time generally at least
4–5 days. Port 25 should remain listening and support multiple concurrent
connections. DNS routing must respect MX preference, implicit MX only when
there are no MX records, and retry alternate destination addresses. These
requirements are a research baseline, not a conformance claim.

An initial review of [RFC 5321](https://www.rfc-editor.org/rfc/rfc5321)
Sections 2.3.10, 3.6.2, 4.5.4, and 6.1 confirms that the Agent is an SMTP
receiver and relay: relay content is unchanged except for trace information;
the queue includes message data and envelope information; retry intervals
SHOULD generally be at least 30 minutes and the give-up time generally needs
to be at least 4–5 days; and returning `250` after end-of-data accepts
responsibility for delivery or relay and must not lead to frivolous message
loss. Section 4.4 requires the Agent to prepend a `Received` trace field
without changing or deleting existing trace lines; no other message mutation
is permitted for an SMTP relay. Section 4.5.4.2 also expects a pending
port-25 listener and support for multiple concurrent SMTP connections.
The queue contract above is a product decision derived from accepting
responsibility at SMTP `250`; its wire-level acknowledgement and durable
cluster guarantees still need implementation and verification. The current
RFC Editor record lists RFC 7504 as an update to RFC 5321, with no obsoleting
RFC, and three verified errata: 1683 changes registered-clause trace-field
ABNF and affects `Received` parser conformance; 4198 corrects SMTP reply-code
role guidance; and 2578 is editorial. Six additional errata are held and six
are rejected. Review each erratum for implementation applicability; the
complete SMTP normative-dependency closure and conformance evidence remain
open.

## Confirmed findings from initial DMARC review

The current DMARC baseline is RFCs 9989, 9990, and 9991, published in May
2026. RFC 9989 obsoletes RFCs 7489 and 9091; the RFC Editor index lists
RFC 9990 for aggregate reports and RFC 9991 for failure reports.

RFC 9989 Sections 5.3 and 8 require a receiver claiming full participation
to discover applicable policy, evaluate SPF/DKIM authenticated identifiers
and alignment, preserve results for reporting, and support `mailto:` report
destinations. Aggregate reports SHOULD be sent at least daily. A receiver
MUST NOT reject a message solely because its published policy is `p=reject`.
This is an initial section review, not a complete RFC 9989 compliance review;
RFCs 9990 and 9991 and all normative references still require full review.

## DKIM mailing-list guidance and SPF failure reporting

RFC 6377 is BCP 167 and provides DKIM mailing-list usage guidance. Its full
text and current errata were reviewed. Verified technical Erratum 4127 corrects
the DKIM Subject-field section reference from Section 5.5 to Section 5.4.1; it
does not change protocol requirements. The remaining normative dependencies
and applicability to Postelyra's migration and signing behavior remain open.

RFC 6652 is a Standards Track specification that updates RFC 4408 and defines
on-demand SPF authentication-failure reports using ARF. Its full text and
current errata were reviewed. Erratum 6579 is held for document update, not a
verified protocol correction. RFC 9991 references RFC 6652 as one method for
requesting SPF failure reports. Applicability to Postelyra's reporting policy
and the complete ARF/SPF profile remain open before implementation. These
report formats do not define spam scoring or deterministic user-feedback
learning.

## Reviewed finding from RFC 7504

RFC 7504 updates RFC 5321 with SMTP replies 521 and 556. Reply 521 is for a
host that never accepts mail, at connection opening; it is not the response
for Satellite source restrictions, a domain-specific refusal, or an ordinary
policy rejection. Reply 556 reports that a forward-pointing domain does not
accept mail, including the null-MX case defined by RFC 7505. The RFC 7504
full text has been reviewed; its RFC 5321 and requirement-keyword dependencies
remain part of the larger pending normative-reference review.

## Reviewed finding from RFC 7505

RFC 7505 defines Null MX as exactly one MX record with preference zero and
exchange `.`; a domain publishing Null MX MUST NOT publish another MX record.
A receiving SMTP server SHOULD respond with `556` and enhanced status `5.1.10`
when a recipient domain publishes Null MX. For a sender domain publishing
Null MX, RFC 7505 recommends against the configuration; a receiver rejecting
such a message uses `550` and enhanced status `5.7.27`. Null MX does not replace
the null reverse-path address. The full RFC 7505 text has been reviewed; the
RFC 1035, RFC 5321, and RFC 7504 dependency texts remain pending. RFC 2119 and
its update RFC 8174 have been reviewed in full.

## Reviewed findings from RFC 6409

The full RFC 6409 text and appendix have been reviewed. It separates message
submission from SMTP transfer: port 587 is the defined submission service,
while port 25 remains message relay. Port 465 implicit TLS requires the
separate RFC 8314 policy. A submission server is an MSA and MUST support SMTP
AUTH; it MUST reject unauthenticated MAIL by default unless it independently
establishes authorization, using reply 530. It MUST ensure SMTP-envelope
domains are fully qualified and, when modifying message text beyond trace
fields, MUST also ensure address-header domains are fully qualified. A null
reverse path is valid. Generic improper MAIL, RCPT, or DATA input uses 554;
detectably invalid address syntax SHOULD be rejected with 501. The MSA SHOULD
support PIPELINING and enhanced status codes, MUST NOT advertise ETRN or ATRN
for submission, and SHOULD answer commands in under two minutes. Error logging
must be bounded against denial of service. Message edits should address a
specific known defect because even valid modifications can break DKIM, PGP, or
S/MIME signatures.

RFC 6409 normatively references RFC 2119, RFC 4954, and RFC 5321, and
obsoletes RFC 4409. RFC 2119/8174, RFC 5321, and RFC 4954 have been reviewed;
the RFC 6409 publication status and errata records have also been checked.
Implementation-specific applicability of verified errata and the current
SMTP extension registry still need review. Its 2011 extension table is not
treated as a current capability list. This records a standards review, not a
compliance claim.

## Reviewed findings from RFC 4954

The full RFC 4954 text, examples, syntax, security section, and appendices
have been reviewed. It obsoletes RFC 2554 and updates RFC 3463. An SMTP server
advertising `AUTH` lists its available SASL mechanisms; that list can change
after STARTTLS. A successful `AUTH` cannot be repeated in one session, and
`AUTH` is forbidden during a mail transaction; both cases receive 503. AUTH
must follow the SASL base64 challenge/response framing, accept case-insensitive
extension keywords, reject malformed base64, and support the maximum response
size required by its offered mechanisms. Servers and clients are required to
implement SASL PLAIN over TLS. A deployment must never offer plaintext
password mechanisms without an external security layer; PLAIN clients must
validate the TLS server certificate and hostname before sending credentials.
SASLprep for authorization identities is a SHOULD, and invalid or prohibited
empty prepared identities fail authentication.

If a server advertises this extension, it must parse the optional `AUTH=` MAIL
FROM parameter even from unauthenticated clients. It is an assertion about the
original submitter, not permission to trust an unverified value. `AUTH=<>`
means unknown and must not be replaced with the relay client's authenticated
identity; untrusted or unauthenticated submissions are treated as `AUTH=<>`
when relayed through an authenticated connection. Successful authentication
SHOULD be identified as `ESMTPA` or `ESMTPSA` in the `Received` field when
appropriate. When PIPELINING is active, `AUTH` is last in its group except for
the narrowly specified one-round-trip initial-response case.

RFC 4954 normatively references older editions of RFC 2821, RFC 4409, RFC
3207, RFC 4234, RFC 4422, RFC 4013, RFC 3454, RFC 3848, RFC 4616, RFC 3280,
and other documents. RFC Editor status and errata records have been checked;
current replacements and update relationships, SASL mechanism registrations,
and implementation-specific applicability of verified errata remain open.
RFC 2119/8174 and RFC 5321 have been reviewed. This records a standards
review, not a compliance claim.

## Reviewed findings from RFC 8314

The full RFC 8314 text and Appendix A have been reviewed. It updates RFCs
1939, 2595, 3501, 5068, 6186, and 6409. Mail access and submission servers
MUST support TLS 1.2 or later. Services SHOULD offer Implicit TLS; clients and
servers SHOULD also support STARTTLS for a transition period. The standard
Implicit TLS endpoints are POP3S on 995, IMAPS on 993, and submissions on 465;
submission STARTTLS remains on 587. Both 465 and 587 provide equivalent
security when TLS is required and certificate validation succeeds. Cleartext
access and submission should be deprecated; a server denying cleartext
authentication MUST give the same denial for valid and invalid credentials.

Clients MUST validate server certificates under RFC 7817 and PKIX, and MUST
NOT treat an invalid certificate as meeting their minimum confidentiality
level. RFC 8314 recommends SRV discovery, preference for TLS and Implicit TLS,
DNSSEC for service records, and TLSA only with DNSSEC. A submission server
SHOULD record the negotiated TLS cipher in the registered `tls` Received
clause. Client certificates are optional and must not be requested unless the
server is configured to accept them; an accepted certificate requires SASL
EXTERNAL or, for IMAP, may use PREAUTH. AVAS filtering remains necessary, and
all scanning proxies or protocol services must preserve the TLS security
requirements. An SMTP relay proxy that intercepts TLS can reduce security.

RFC 8997 updates RFC 8314 because RFC 8996 deprecates TLS 1.1: the applicable
minimum is TLS 1.2, and the updated guidance removes earlier TLS versions from
the transition recommendations. Apply that floor to email access and
submission profiles; do not infer the SMTP relay policy or cipher-suite list
from this service-specific update. RFC 8997's complete text was reviewed, but
the wider TLS BCP, cipher, certificate, and error-handling decisions remain
open.

The normative references include older versions of POP3, IMAP, SMTP
submission, TLS, DNSSEC, PKIX, service discovery, and security BCPs. Current
replacements, RFC Editor status/errata, IANA port and Received-clause
registrations, and the current TLS cipher guidance still need review. RFC
8314's update by RFC 8997 is recorded here; this is not a compliance claim.

## RFC 5321 normative dependency register

RFC 5321 lists RFCs [821](https://www.rfc-editor.org/rfc/rfc821),
[1035](https://www.rfc-editor.org/rfc/rfc1035),
[1123](https://www.rfc-editor.org/rfc/rfc1123),
[5322](https://www.rfc-editor.org/rfc/rfc5322),
[2119](https://www.rfc-editor.org/rfc/rfc2119),
[5234](https://www.rfc-editor.org/rfc/rfc5234),
[4291](https://www.rfc-editor.org/rfc/rfc4291),
[3848](https://www.rfc-editor.org/rfc/rfc3848),
[1870](https://www.rfc-editor.org/rfc/rfc1870), and
[3864](https://www.rfc-editor.org/rfc/rfc3864), plus ANSI X3.4-1968.
RFC 2119 and RFC 8174, which updates it, have been reviewed in full; the other
listed dependency texts and ANSI character standard remain pending. Current
status and replacement/update relationships for each, plus IANA-registered
trace-field and SMTP extension values, must be checked before the native SMTP
implementation is called conformant.

RFC 2119 defines the uppercase requirement keywords and their force; RFC 8174
clarifies that only all-uppercase forms carry those defined meanings and
updates BCP 14. The full text of both has been reviewed. RFC 8174's sole
normative dependency, RFC 2119, is also reviewed; current errata checks remain
part of the standards closeout.

## IMAP4rev2 conformance findings

RFC 9051 is the Standards Track IMAP4rev2 specification and obsoletes
RFC 3501. Its identity model makes durable storage and replication part of
protocol correctness: UIDs are nonzero, strictly ascending, and never reused
within a UIDVALIDITY epoch; UIDNEXT advances when messages arrive; and a
mailbox name, UIDVALIDITY, and UID identify an immutable message. Restore,
replication, migration, rename, and mailbox recreation therefore need explicit
identity semantics. APPEND and COPY must not partially mutate a mailbox when
they fail; MOVE must preserve each message in at least one mailbox.

The implementation baseline includes strict CRLF framing, the protocol state
machine, tagged and continuation responses, unsolicited updates, IDLE, and
the required IMAP4rev2 command set. Advertised capabilities must match
implemented behavior. RFC 9051 incorporates functions from older extensions,
but CONDSTORE/QRESYNC, OBJECTID, SORT/THREAD, ACL, QUOTA, and other optional
features need separate RFC review and an explicit capability decision.
Mailbox names use Net-Unicode and consistent NFC normalization. Shared and
other-user namespaces require explicit access controls. Keep authentication
password mechanisms unavailable before transport protection, implement the
required implicit-TLS service, and support STARTTLS if cleartext IMAP is
offered.

The RFC Editor lists verified errata 7323, 8030, and 8863; reported errata
7246, 7343, 7518, 7593, and 8001; and held errata 6826 and 9240. Applicability
must be resolved in tests, especially BINARY partial-fetch syntax, empty
response text, sequence-set examples, SUBSCRIBE idempotence, and large partial
fetch offsets. RFC 2683 is recommended implementation guidance. Full review
of RFC 9051's normative dependencies and selected extensions remains open;
the review does not establish implementation compliance.

RFC 9051 §6.3.13 incorporates IDLE into IMAP4rev2. RFC 2177 remains relevant
if IMAP4rev1 client compatibility is selected; its IDLE capability must then
be advertised and implemented as specified for that protocol version. RFC
9051 §6.1.1 also states that registered IMAP4rev1 extensions remain valid for
IMAP4rev2 unless an extension says otherwise. RFC 7162 therefore applies to
IMAP4rev2 by default; verify its dependencies and extension-specific
exceptions before advertising CONDSTORE or QRESYNC. Its verified Erratum 5055
corrects a response-code example. The final IMAP version and extension profile
remain open.

Conformance tests must cover parser/state validity, literals and framing,
authentication/TLS capability changes, UIDVALIDITY and UIDNEXT through
concurrent delivery and restore, command atomicity under storage failures,
unsolicited response ordering, IDLE lifecycle, shared-mailbox permissions,
UTF-8/NFC names, MIME fetches, reported/held errata, and exact capability
advertisement. Test UID boundaries around 32-bit sizes and partial offsets.

## DNSSEC core findings for service discovery

The full texts of [RFC 4033](https://www.rfc-editor.org/rfc/rfc4033) and
[RFC 4034](https://www.rfc-editor.org/rfc/rfc4034), including appendices,
references, and security considerations, have been reviewed. RFC 4033 is
updated by RFCs 6014 and 6840; verified technical erratum 3043 corrects its
Section 1 `Updates` list by removing RFC 3007. RFC 4034 is updated by RFCs
4470, 6014, 6840, 6944, 9077, 9824, and 9905. Its current RFC Editor errata
page lists four verified errata (1062, 193, 3045, 4552), held technical
erratum 2681, and rejected editorial erratum 2824. Verified technical
erratum 3045 removes the same incorrect RFC 3007 relationship from RFC 4034.
Erratum 4552 corrects the key-tag calculation: carry bits are folded into
the result before taking its lower 16 bits. The still-held erratum 2681
addresses that same calculation; follow the verified correction. Erratum
1062 raises a possible error in the canonical-RDATA embedded-name list but
supplies no replacement text, so its implementation applicability remains
open. Erratum 193 affects only the legacy algorithm-1 key-tag formula, and
erratum 2824's suggested wildcard-label rewording was rejected.

RFC 4034 defines DNSKEY, DS, RRSIG, and NSEC records and their exact wire,
presentation, canonicalization, ordering, and key-tag rules. The complete
RFC 4035 text, appendices, references, and security considerations have now
been reviewed. Its resolver rules require an explicit authenticated trust
anchor, validation of DNSKEY chains and signatures, correct wildcard and
authenticated-denial proofs, and bounded work. Missing DNSSEC records do not
prove a zone is unsigned; a missing DS proof and unsupported authenticated
algorithms have specific insecure-chain handling. Bogus validation must not
be presented as ordinary successful data. Secure, insecure, bogus, and
indeterminate remain distinct outcomes. RFC 6840 clarifies processing and
must be read with RFC 4035 for current behavior.

RFC 4035's current RFC Editor record lists updates RFCs 4470, 6014, 6840,
8198, 9077, 9520, and 9824. The errata page lists verified technical errata
3044 (remove the incorrect RFC 3007 update relationship) and 5226 (clarify
authoritative DS handling at a child zone cut), held technical erratum 8037
(limit signature verification work when multiple DNSKEYs match), and
rejected technical erratum 7972. In particular, implement bounded signature
work in light of the held KeyTrap-related erratum and RFC 9520's DNS failure
caching guidance; do not treat the proposed SHOULD replacement in erratum
8037 as already normative text.

The full text and appendices of [RFC 6840](https://www.rfc-editor.org/rfc/rfc6840)
were also reviewed. It updates RFCs 4033, 4034, 4035, and 5155, promotes
NSEC3 and SHA-2 support within the DNSSEC document family, and has its
registry references updated by RFC 8749. Validators must distinguish
ancestor-delegation proofs, check CNAME presence in NSEC/NSEC3 NODATA proofs,
and establish an actual delegation before treating it as insecure. Other
critical clarifications include validating all returned RRsets for ANY,
handling unknown DS digests like unknown key algorithms, accepting any
valid covering RRSIG while rejecting only if all fail, and bounded BAD-cache
protection. Verified errata 4924, 4927, and 4928 add references for the AD,
CD, and DO flags in the IANA header-flags registry; held erratum 8038
proposes reducing the ANY-validation work requirement, while rejected
erratum 4191 does not change the signed-zone algorithm wording. Follow the
published RFC text and independent resource bounds unless a later RFC updates
it.

The full text, examples, and appendices of [RFC 5155](https://www.rfc-editor.org/rfc/rfc5155)
were reviewed. NSEC3's Opt-Out proof does not authenticate existence or
nonexistence of covered insecure delegations; it must not be reported as
fully authenticated data. Implement the bounded iteration requirements,
ignore unsupported hash algorithms as specified, use correct base32hex
presentation, preserve one coherent parameter set when serving proofs, and
validate closest-encloser, wildcard, DS, CNAME, and empty-nonterminal cases.
Opt-Out has material downgrade/security tradeoffs and MUST NOT be a zone
signing default. Verified errata 3441 clarifies NODATA proofs for empty
non-terminals under Opt-Out, 3544 corrects the encoding name to base32hex,
and 4622 clarifies query behavior for NSEC3 owner names. Erratum 4993 remains
reported; rejected erratum 3479 confirms that the example's characters are
valid base32hex. The RFC Editor lists updates RFCs 6840, 6944, 9077, 9157,
9276, and 9905.

The full text and appendices of [RFC 9276](https://www.rfc-editor.org/rfc/rfc9276)
were reviewed; it updates RFC 5155 and is BCP 236. For publishers, prefer
NSEC where suitable; when NSEC3 is needed, use SHA-1 with zero extra
iterations and an empty salt, and reserve Opt-Out for very large, sparsely
signed zones. Resolvers may return insecure or SERVFAIL for nonzero iteration
counts, but must authenticate the NSEC3 signature before returning insecure;
align the insecure threshold with the SERVFAIL threshold to avoid creating
an attacker-controlled downgrade interval. EDE code 27 is “Unsupported NSEC3
Iterations Value” and was verified in the current IANA registry. Verified
editorial erratum 7104 fixes “opt-opt” to “opt-out”; rejected erratum 8090
does not provide a replacement reference. Historical resolver deployment
measurements are explicitly not current operating limits.

The full text and errata search for [RFC 9077](https://www.rfc-editor.org/rfc/rfc9077)
were reviewed; no errata are currently listed. It updates RFCs 4034, 4035,
5155, and 8198: authoritative NSEC/NSEC3 TTLs MUST be the lesser of the
zone SOA TTL and SOA.MINIMUM, preventing aggressive negative caching from
outliving the negative answer's intended lifetime. RFC 8198 recommends a
maximum effective negative TTL of 10,800 seconds; resolvers may derive
proof-record TTLs from the SOA values, and wildcard validity is also capped
by the proof TTL. This requires cache and synthesized-answer tests around
SOA TTL, SOA.MINIMUM, proof expiry, signature expiry, and wildcard expiry.

The full text and appendices of [RFC 8198](https://www.rfc-editor.org/rfc/rfc8198)
were reviewed; it updates RFC 4035 and is updated by RFC 9077. A validating
resolver SHOULD synthesize negative and wildcard answers only when cached,
validated proof data is sufficient; otherwise it MUST query authoritative
servers. Opt-Out NSEC3 spans cannot prove nonexistence for aggressive
negative caching, and implementation errors must fall back to ordinary
resolution. Synthesized answers expire at the effective proof TTL or
signature expiry, with the RFC 9077 limit on effective negative TTLs. Cache
logic must preserve DNSSEC validation and CD-bit behavior and distinguish
NXDOMAIN from empty non-terminals. Appendix A recommends an ordered index
by signer zone for finding covering proofs. The RFC Editor currently lists
no errata for RFC 8198.

The full text of [RFC 4470](https://www.rfc-editor.org/rfc/rfc4470) was
reviewed; it updates RFCs 4034 and 4035. Its minimal-covering NSEC method
creates and signs proofs online, so it requires checking that no generated
span covers an existing name, signing with each zone algorithm, and defenses
against key exposure and denial-of-service costs. It reduces zone walking
at substantial signing complexity and is an optional signer strategy, not
a resolver shortcut. Verified erratum 81 fixes escaped characters in an
example. Technical erratum 6734 remains reported and questions an example's
wildcard-denial explanation without supplying a replacement; do not use
that example claim as a protocol requirement.

RFC 6014 changes DNSSEC algorithm-number allocation procedure but does not
select safe algorithms. RFC 9157 updates RFC 6014; RFC 9904 obsoletes RFC 8624
and moves the canonical algorithm implementation/use recommendations into
the live IANA DNSSEC algorithm registries. RFC 9905 updates RFC 4034 and
RFC 5155: RSASHA1 and RSASHA1-NSEC3-SHA1 MUST NOT be used for new signing or
DS records, while validating resolvers MUST continue to support validation
for deployed zones. RFC 9906 updates RFC 5933: ECC-GOST and GOST R 34.11-94
are deprecated; GOST 2012 requirements are unchanged. For deprecated SHA-1
signatures or GOST records, follow the specified insecure treatment rather
than treating them as authenticated secure data or as an unexplained
validation failure.

The full text of [RFC 6014](https://www.rfc-editor.org/rfc/rfc6014) was
reviewed; it updates RFCs 4033, 4034, and 4035 and is updated by RFC 9157.
It changes algorithm-number registration to “RFC Required” and explicitly
does not set algorithm strength, preference, or implementation requirements.
The current IANA registry and later algorithm guidance determine those
choices; private-use identifiers 253 and 254 remain for private testing.
The RFC Editor currently lists no errata for RFC 6014.

The full text of [RFC 9157](https://www.rfc-editor.org/rfc/rfc9157) was
reviewed; it updates RFCs 5155, 6014, and 8624 and is updated by RFC 9904.
It changes DS-digest, NSEC3 hash, NSEC3 parameter, and NSEC3 flag registry
registration to “RFC Required” and clarifies that usage recommendations
also address algorithms defined outside the Standards Track. Registry
registration and presence do not establish algorithm safety: that decision
requires the security literature and current algorithm guidance. The RFC
Editor currently lists no errata for RFC 9157.

The full text of [RFC 9558](https://www.rfc-editor.org/rfc/rfc9558) was
reviewed. This Informational, independent-submission document specifies
DNSSEC Algorithm 23 (GOST R 34.10-2012) and DS digest type 5 (GOST R
34.11-2012); it makes support OPTIONAL and warns that these national
algorithms have not been independently analyzed by the IETF or IRTF. The
reproducible signature nonce in its example MUST NOT be reused. It advises
dual-algorithm KSK publication for interoperability where GOST is deployed.
Its historical registry entries do not imply general suitability or
preference; use current RFC 9904/IANA guidance and RFC 9906 deprecations.
The RFC Editor errata search returned no matching reports as of 2026-12-15.

The full text, appendices, and errata for [RFC 6698](https://www.rfc-editor.org/rfc/rfc6698) were reviewed; it is updated by RFCs 7218, 7671, and 8749. Its TLSA RR binds certificate data to a service name, transport, and port. Only a secure DNSSEC validation state permits use: bogus state aborts/prevents TLS, while insecure/indeterminate or no usable association follows ordinary TLS validation. A secure usable TLSA set must be applied, and no match aborts the handshake. All usage types 0–3, selectors 0–1, and matching types 0–1 are mandatory; SHA-512 matching type 2 is SHOULD. Unknown/malformed/locally prohibited associations are unusable. TLSA lookup requires trustworthy validation status, and an enabled DANE policy must not continue TLS after DNS validation fails. Usage 2 changes trust-anchor and revocation semantics; selector 1 can widen acceptance compared with full-certificate matching. Provisioning must account for CNAME/DNAME and the exact prefixed service owner; rollover publishes both associations before switching keys and waits for TTL expiry. RFC Editor erratum 3594 is rejected as overtaken by events. Current SMTP use is specified more directly by RFC 7672 and must not be inferred solely from this generic TLSA RFC.

The full text and errata of [RFC 7671](https://www.rfc-editor.org/rfc/rfc7671) were reviewed; it updates RFC 6698 and has no matching errata. For clients, secure TLSA data is mandatory authentication input; bogus DNSSEC state aborts TLS. DANE-EE (3) and DANE-TA (2) are the recommended usage subset; DANE-EE binds identity solely through the TLSA RRset, so certificate name and expiry checks do not apply, while DANE-TA requires a correctly presented trust anchor; digest/SPKI associations require the TA in the handshake, while a full certificate association may supply it in DNS. For secure CNAME expansion, use the final TLSA base domain in lookup, SNI, and (except DANE-EE) certificate-name verification; fall back to the original base only when target lookup finds no TLSA set. SMTP has protocol-specific rules in RFC 7672. Publishers must ensure every published usage/selector/matching combination independently matches the current chain, publish transitions at least two TTLs ahead, and never let cached TLSA data validate only an old/future chain. Digest agility discards unusable data and uses the strongest supported digest for each usage/selector while retaining full-match records; SHA-256 remains required, SHA-512 is recommended, and digest-only large records should be avoided. RFC 7671's TLS 1.0 minimum is superseded by RFC 8996's prohibition on negotiating TLS 1.0/1.1.

The full text and errata of [RFC 7672](https://www.rfc-editor.org/rfc/rfc7672) were reviewed. It specifies downgrade-resistant opportunistic DANE TLS for MTA-to-MTA SMTP and explicitly excludes MUA-to-MSA submission. A security-aware resolver is required: bogus, indeterminate, timeout, malformed response, and SERVFAIL are lookup failures, not permission to downgrade; delivery skips that server or is delayed. Secure/insecure absence is a definitive no-TLSA result. With secure usable TLSA data, STARTTLS and authentication are mandatory; any failure skips the host or delays delivery. A secure nonempty but wholly unusable TLSA set still mandates encryption, but not authentication. Insecure TLSA or authenticated TLSA absence allows legacy opportunistic TLS, including cleartext if the peer has no TLS. MX preference takes precedence over selecting a lower-preference host merely because it has TLSA. For secure MX data, each MX host is assessed independently; bogus address/TLSA resolution must not be bypassed. TLSA lookup ordering, CNAME security status, MX/base-domain reference names, and SNI use are specified. SMTP DANE recommends DANE-EE(3) SPKI SHA-256, with DANE-TA(2) certificate SHA-256 as a secondary profile; PKIX usages 0/1 SHOULD NOT be published for port 25. DANE-EE skips certificate name/expiry checks; DANE-TA requires the TA in the presented chain and matching name checks. TLSA key rotation publishes current and next associations together and removes the old association only after DNS caches expire. Selective STARTTLS is prohibited for servers publishing TLSA records. RFC Editor erratum 5395 is verified (use RFC 4033, not RFC 4035); erratum 6283 is held and corrects an inconsistency in DANE-TA reference identifier handling. RFC 7671's TLS 1.0 minimum is superseded by RFC 8996's TLS 1.0/1.1 prohibition.

The full text and errata of [RFC 7673](https://www.rfc-editor.org/rfc/rfc7673) were reviewed; no matching errata were found. For SRV-based client protocols, the SRV RRset and its entire CNAME/DNAME chain must validate securely before the DANE-SRV procedure applies; bogus SRV lookup aborts service discovery, while insecure/no SRV permits protocol-defined fallback. Query addresses for each SRV target and require at least one secure address RRset before querying TLSA. Bogus/indeterminate address or TLSA lookup skips that endpoint. TLSA owner uses the SRV target hostname, port, and transport, never the service domain. Secure usable TLSA requires TLS and DANE authentication; insecure/no TLSA permits protocol policy to decide TLS. SRV priority/weight selection is unchanged and must not prefer secure targets at a worse priority. With TLSA DANE-EE, certificate identity checks are omitted; otherwise validate using service and target identifiers according to the DNSSEC status and CNAME rules. Parallel address/TLSA lookups are safe only if TLSA is discarded when the dependent address data is not secure. RFC 7673 is generic and leaves fallback details to each application protocol; IMAP/POP service discovery must be aligned with RFC 6186 rather than inventing generic fallback behavior.

The full text and errata search for [RFC 8461](https://www.rfc-editor.org/rfc/rfc8461) were reviewed. MTA-STS discovers a domain policy using `_mta-sts` TXT version/id and fetches the policy over HTTPS at the fixed well-known path; HTTPS requires a trusted, unexpired certificate for `mta-sts.<policy-domain>`, HTTP 200, and no redirects or sender-side HTTP caching. Unknown fields are ignored, duplicate non-repeated fields after the first are ignored, and invalid/ambiguous TXT data is treated as no available policy without deleting a previously cached policy. A cached policy remains enforceable until `max_age` (maximum 31,557,600 seconds), even when refresh fails; senders SHOULD refresh proactively and report repeated failures. `enforce` requires an allowed MX pattern, STARTTLS, and a valid PKIX DNS-ID certificate; failed candidates are transient/unreachable and permanent failure requires checking for a changed TXT policy first. `testing` permits delivery but reports failures; `none` deactivates policy. Smart-host domains use the relay's policy, and subdomains do not inherit parent policy. MX traversal and preference order must be preserved; do not prefilter into a two-pass loop-prone algorithm. Senders supporting MTA-STS MUST NOT let MTA-STS override failing DANE. SMTP SNI uses the MX hostname; HTTPS policy fetching uses the policy host. TLS 1.2 or newer is required, consistent with later TLS deprecation guidance. Four RFC Editor errata are reported and unresolved: 6253 (LF vs CRLF policy line separators), 6285 (TXT field delimiter whitespace), 7282 (`max_age` ABNF digit bound), and 6525 (uppercase normative `MUST NOT`); assess the substantive parser edge cases against the published requirements and do not treat reports as verified corrections.

The full text and errata of [RFC 8460](https://www.rfc-editor.org/rfc/rfc8460) were reviewed. TLSRPT discovers `_smtp._tls` TXT policies with `rua` destinations over `mailto` and/or HTTPS. It reports aggregate policy, success, failure, routing, DNS, STARTTLS, DANE, and MTA-STS results as I-JSON, normally for a full UTC day, delayed and gzip-compressed. Email reports use the registered multipart/report structure and must be DKIM-signed; report transmission via SMTP MUST proceed despite TLS-related failures and must not itself be counted in the next report. HTTPS delivery uses POST, with optional certificate-validation bypass allowed by the RFC; retries should continue for up to 24 hours with backoff. Policy data can disclose sending/receiving IPs, MX hostnames, HELO values, and implementation details, so collection, aggregation, retention, access, and outbound delivery need privacy controls. Treat inbound reports and URLs as untrusted; do not fetch arbitrary additional-information URIs automatically, evaluate content, or permit gzip/path traversal attacks. Erratum 8070 is verified and corrects “receiver” to “reporter”; 8303 is reported, 5889 and 6241 are held for document update, and 8582 is rejected. The live IANA DKIM Service Types registry was checked on 2026-12-15 and lists only `email` and `*`; it does not list the `tlsrpt` type recommended by RFC 8460 and discussed in the held erratum 5889. Erratum 6241 identifies a `mx-host` scalar/array mismatch in the JSON example but is held because implementations already use the current form. Do not silently treat unresolved reports as normative corrections.

The full text of [RFC 9364](https://www.rfc-editor.org/rfc/rfc9364) was
reviewed. BCP 237 recommends DNSSEC as the best current practice for DNS
data origin authentication and consolidates the core RFCs, extensions,
algorithm documents, registries, and errata-review requirement. It does not
update the core protocol, and its document inventory explicitly is not
comprehensive; newer RFCs and live registries must still be checked. Its
2018 deployment statistics are historical and are not current measurements.
The RFC Editor errata search returned no matching reports as of 2026-12-15.

The full text of [RFC 9824](https://www.rfc-editor.org/rfc/rfc9824) was
reviewed. It updates RFCs 4034 and 4035 and defines Compact Denial of
Existence for online-signing authoritative servers. A nonexistent name
gets a signed NODATA answer with synthetic NXNAME type 128 in its NSEC
bitmap; explicit NXNAME queries return FORMERR, optionally with EDE 30.
The optional Compact Answers EDNS flag (CO bit 1) coordinates NXDOMAIN
restoration, but DNSSEC-aware applications may still see NOERROR/NODATA
and need to inspect the signed bitmap. Wildcard, empty-nonterminal, and
unsigned-referral proofs have distinct construction rules. NSEC3 is
available for migration convenience, but the RFC sees no known advantage
over NSEC and recommends zero iterations, empty salt, and no Opt-Out.
Compact proofs prevent aggressive NXDOMAIN and wildcard synthesis under
RFC 8198 and may increase authoritative query load under random-subdomain
attacks; this is an optional signer strategy, not a resolver behavior.
The RFC Editor errata search returned no matching reports as of 2026-12-15.

The full text of [RFC 6944](https://www.rfc-editor.org/rfc/rfc6944) was
reviewed. It updates the listed DNSSEC algorithm RFCs with implementation
status labels, but its table is historical and must be read with later
RFCs and current IANA registries: “must implement” is an interoperability
requirement, while “recommended” and “optional” have distinct meanings.
Verified erratum 4932 adds a registry reference for the RSAMD5 MUST NOT
IMPLEMENT status; verified erratum 4083 adds the missing RFC 6605 reference.
RFC 9904 and RFCs 9905/9906 now provide newer registry-based usage guidance
and SHA-1/GOST updates, so RFC 6944 alone is not the current algorithm
profile.

The full RFC 9904, 9905, and 9906 texts were reviewed. The live IANA DNSSEC
algorithm and DS digest registries were checked on 2026-12-15. Their columns
distinguish signing/delegation use from validation use and implementation
requirements. RSASHA256 and ECDSAP256SHA256 are RECOMMENDED for signing and
validation and MUST be implemented; Ed25519 is RECOMMENDED for signing,
validation, and implementation. SHA-1 digest is MUST NOT for new DS
delegation but MUST be implemented for validation. ECC-GOST and GOST R
34.11-94 are MUST NOT across their current registry columns. The registries
also contain ML-DSA-44 and MTL-ML-DSA-44 entries dated 2026-08-10 and
2026-12-03, respectively, each marked MAY and linked to Internet-Drafts
rather than stable RFC specifications. Their semantics, security guidance,
interoperability, resource costs, and eventual status remain open; the
entries alone do not select either for Postelyra.

For Postelyra's future email-client service discovery, the resolver interface
must preserve lookup failure separately from an authenticated negative
answer and from a positive answer's DNSSEC status. A trusted validating
resolver may provide validation status; an untrusted resolver's AD bit alone
must not be treated as proof. A bogus answer or validation failure must not
be turned into ordinary SRV data. RFC 8314 recommends DNSSEC for service
records, while RFC 6186 does not make signed SRV data a universal precondition.
Therefore behavior for insecure/indeterminate answers, resolver failure, and
RFC 6186 fallback remains an explicit product decision; this review does not
authorize silent fallback around DNSSEC failure. DANE TLSA processing is
separate and requires authenticated DNS data under RFCs 6698 and 7671.

This is not a full review of the DNSSEC document and normative-dependency
set, or a DNSSEC implementation claim. Errata applicability is reviewed for
RFCs 4033, 4034, 4035, 4470, 5155, 6014, 6840, 6944, 8198, 9077, 9157,
9276, 9364, 9558, 6698, 7671, 7672, and 9824. RFC 8461 has four unresolved reported errata; RFC 8460 has one verified, one reported, two held, and one rejected erratum. Errata applicability and review of normative dependencies remain open for
other TLS-reporting specifications. Complete those reviews before fixing the
resolver contract or claiming protocol conformance. Recheck live IANA
algorithm values whenever finalizing that contract.

## Email client service discovery findings

The full RFC Editor texts of [RFC 6186](https://www.rfc-editor.org/rfc/rfc6186),
[RFC 2782](https://www.rfc-editor.org/rfc/rfc2782), and
[RFC 8553](https://www.rfc-editor.org/rfc/rfc8553), plus their errata pages,
were reviewed. RFCs 6186 and 8553 had no matching errata. RFC 2782 has verified
editorial erratum 6600 (a typo in a fictional example), technical erratum
8120 held for document update (the example's stated weight distribution is
imprecise), and rejected erratum 2984 (a proposed correction to the weight
selection algorithm was not accepted). RFC 8552 defines the registry for
global underscore-prefixed DNS names and requires public specifications to
register each global name. Its current RFC Editor errata page lists eight
verified editorial errata (6551, 6772, 6777, 7064–7068) and held editorial
erratum 5665. The IANA registry was checked on 2026-12-15; it includes the
SRV `_tcp` entry under RFC 2782. A wildcard DNS answer can match an
underscored name without containing data valid for that service context, so
client discovery must validate the resulting records and TLS identity rather
than treating a wildcard response as proof of service ownership. RFC 6186
updates RFCs 1939 and 3501
and defines DNS SRV discovery for email access and submission. RFC 8553 is
BCP 222 and updates RFCs 2782 and 6186: the global underscored SRV protocol
label SHOULD be registered in the IANA "Underscored and Globally Scoped DNS
Node Names" registry defined by RFC 8552. This preserves existing SRV
records and does not change their wire format. RFC 6335 updates RFC 2782:
the SRV Service label MUST be a valid service name, 1–15 ASCII letters,
digits, and internal hyphens with at least one letter and no adjacent
hyphens, and SHOULD be
registered with IANA. The current registry contains the RFC 6186 names
`submission`, `imap`, `imaps`, `pop3`, and `pop3s`; their standard ports are
587, 143, 993, 110, and 995, respectively. RFC 6335 erratum 3814 is
verified technical but DCCP-specific; erratum 4999 is held technical and
concerns port assignment when an assignee cannot be contacted. Neither
changes email SRV discovery. The service labels are
`_submission`, `_imap`, `_imaps`, `_pop3`,
and `_pop3s`; the protocol and security associated with each label must be
respected by clients rather than inferred from a port number alone.

RFC 2782 requires a client to parse every SRV answer and attempt the lowest
numeric priority it can reach. Same-priority targets SHOULD be tried in
weight-defined order, using the specified weighted-selection procedure. That
procedure includes a random value from zero through the total weight,
inclusive, which gives the first record in the algorithm's chosen ordering
an extra outcome; implementers should not assume mathematically exact weight
ratios. A target of `.` means the service is unavailable. If a protocol
specification uses SRV, RFC 2782 requires that specification to define the
service label and include security considerations. RFC 6186 says that when
both IMAP and POP3 are offered, providers SHOULD publish both and express
preference through SRV priority.

STARTTLS-capable service records do not remove the requirement to negotiate
TLS before sending credentials when the user requested TLS. Client TLS
identity validation must follow the applicable email identity rules; RFC
7817's reference to RFC 6125 must be read with its replacement, RFC 9525.
RFC 6186's authentication-ID guidance prefers trying the full email address
before the local part.

The review establishes protocol requirements, not a deployed discovery
profile. Decisions still needed include which records Postelyra publishes,
how disabled services are represented, fallback behavior when SRV is absent,
the interaction with implicit TLS and STARTTLS, and how discovery results are
matched to certificates and configured accounts. Tests must cover priority
and weight selection, unavailable targets, malformed or absent records,
TLS identity mismatch, and credential withholding before required TLS.

## POP3 conformance findings

The full-text review of RFCs 1939 and 2449 establishes the baseline behavior
for a POP3 implementation. RFC 1939 defines the authorization, transaction,
and update states. `DELE` marks a message for deletion; deletion is committed
only by a successful `QUIT` that enters the update state. A failed or
aborted session must leave the mailbox unchanged. `RETR` uses CRLF lines and
dot-stuffing, and its declared octet count must match the transmitted message
representation. UIDL values must remain stable for each message and must not
be reused within a maildrop for as long as that maildrop exists, as required
by verified technical [RFC 1939 Erratum 529](https://www.rfc-editor.org/errata/eid529).
RFC 2449 adds `CAPA` and capability-negotiation rules, including command-state
constraints and ordering around pipelining.

RFC 1939 has verified errata 529 and 8627; errata 1088 is held for document
update and 4852 is rejected. RFC 2449 has no listed errata. This inventory
does not establish conformance: RFC 5034 AUTH, SASL mechanisms, RFC 8314/7817
TLS requirements, RFC 6186 discovery, and MIME parsing remain dependencies
for the selected service profile.

Conformance tests must cover the state transitions and deletion commit rule,
mailbox locking and concurrent sessions, UIDL stability and non-reuse across
message deletion for the lifetime of the maildrop, exact `LIST`/`RETR`
octet counts, CRLF normalization, dot-stuffing, multiline response framing,
CAPA availability and state, pipelining order, LOGIN-DELAY, EXPIRE,
RESP-CODES, and disconnects during update. Test fixtures must include
malformed commands, oversized lines, empty mailboxes, and messages containing
leading dots and line-ending edge cases.

## POP3 authentication and TLS identity findings

RFC 2595's full text and errata page were reviewed. It defines IMAP `STARTTLS`
and POP3 `STLS` state transitions, capability refresh after TLS, and safeguards
against sending clear-text credentials without adequate encryption. Its old
mandatory TLS 1.0-era cipher-suite requirement must be interpreted with the
later email TLS profile: RFCs 8314 and 8997 set current protocol-version
requirements, while RFC 8996 prohibits TLS 1.0/1.1 negotiation. RFC 2595 also
requires clients to check the server identity and discard pre-TLS capabilities;
RFCs 7817 and 9525 supply the current email service-identity rules. Its errata
are both held for document update: technical erratum 1076 concerns wildcard
matching, now governed by current identity guidance, and editorial erratum
3398 corrects a spelling error. These are recorded rather than applied as
unreviewed changes to the protocol.

The conformance plan must exercise IMAP `STARTTLS` only before authentication
and POP3 `STLS` only in AUTHORIZATION; verify that clients stop issuing
commands until the TLS handshake completes; and ensure both clients and
servers evaluate whether the negotiated protection meets local policy. After
the upgrade, test that capability caches are discarded and refreshed, that
IMAP advertises `LOGINDISABLED` when required and rejects `LOGIN` accordingly,
and that POP3 advertises `STLS` through `CAPA` only when permitted. Credential
tests must prove that clear-text password mechanisms stay unavailable on
unprotected connections under the secure policy, and that certificate
hostname/SRV-ID mismatches fail according to the current email identity
profile. These are required test cases, not evidence that implementation
coverage already exists.

The full RFC Editor texts of [RFC 5034](https://www.rfc-editor.org/rfc/rfc5034),
[RFC 4422](https://www.rfc-editor.org/rfc/rfc4422),
[RFC 4616](https://www.rfc-editor.org/rfc/rfc4616), and
[RFC 7817](https://www.rfc-editor.org/rfc/rfc7817) were reviewed, including
their security considerations, appendices, examples, and references. RFC
5034 is Standards Track, obsoletes RFC 1734, and updates RFC 2449. RFC 4422
is Standards Track and obsoletes RFC 2222. RFC 4616 is Standards Track and
updates RFC 2595. RFC 7817 is Standards Track and updates RFCs 2595, 3207,
3501, and 5804. These are text reviews, not claims of implementation
conformance.

RFC Editor errata searches found no listed errata for RFCs 5034, 4422, or
7817. RFC 4616 has erratum 6235 (Verified; missing article in a sentence in
Section 1) and 2629 (Held for Document Update; a typo in Section 1). Neither
changes protocol behavior. These states were checked during this review and
must be rechecked when the register is finalized.

RFC 5034 defines the POP3 SASL profile. `AUTH` is valid only in AUTHORIZATION;
once it succeeds, another AUTH in that session must be rejected. Challenges
are `+ ` followed only by Base64 data; cancellation is a single `*`, which
the server must reject. Initial responses distinguish absent from empty
(`=`); if the client omits a required initial response, the server sends an
empty challenge. Invalid Base64 must be rejected, including invalid padding
placement. The server must handle the largest SASL challenge/response sizes
for mechanisms it offers, and must reject failed authentication. The
authorization identity is a username; SASLprep SHOULD be used, while a failed
or prohibited empty prepared identity MUST fail authentication. If SASL
negotiates a security layer, each side must activate it at the precise stream
boundary specified by RFC 5034; previously learned capability information
must be discarded when the layer starts. TLS is applied outside SASL
encoding. The service name is `pop`.

For interoperability RFC 5034 requires both clients and servers to implement
PLAIN over TLS. A server must support a configuration that does not advertise
or permit plaintext password mechanisms until STLS has established TLS; RFC
4616 says PLAIN SHOULD be advertised and used only when adequate data
confidentiality is present. RFC 8314 also defines implicit-TLS POP3S. The
interaction between RFC 5034's literal “unless STLS has been used” wording
and implicit TLS established before POP3 begins needs an explicit profile
decision: permit PLAIN when the transport is already protected by valid
implicit TLS, while keeping PLAIN unavailable on an unprotected port. This
interpretation should be validated against interoperability clients and
recorded; do not silently treat a cleartext connection as protected.

RFC 4422 defines authentication and authorization identities separately.
The server verifies credentials and separately authorizes acting as the
requested identity; failure of either fails authentication. SASL mechanism
negotiation is vulnerable to downgrade unless protected or revalidated.
Implementations SHOULD avoid advertising or continuing mechanisms that fail
their minimum security policy and SHOULD verify negotiated protection meets
that policy. A SASL security layer must close the transport on encode/decode
failure; receivers must not blindly allocate memory based on an untrusted
security-layer length. Only one successful authentication is allowed unless
the application protocol explicitly permits more. SASL does not make a weak
mechanism secure; mechanism choice, policy, and external TLS protection remain
application responsibilities.

RFC 4616 PLAIN sends one UTF-8 message containing `authzid NUL authcid NUL
password`. NUL is prohibited within each field; servers must accept each
field up to 255 octets. The server verifies authentication credentials and
must separately authorize the requested authorization identity. SASLprep is
RECOMMENDED for preparing credentials; if preparation fails or yields an
empty string, verification fails. PLAIN provides no integrity or
confidentiality itself. Implementations SHOULD NOT advertise or use it absent
adequate external data-security protection. The password is exposed to the
server itself, so it must be treated as a reusable credential and never
logged.

RFC 7817 applies to email clients using POP, IMAP, SMTP submission, and
ManageSieve; it explicitly does not define MTA-to-MTA SMTP identity checks.
After certificate path validation, a client MUST check the server identity
against its trusted reference identifiers to prevent man-in-the-middle
attacks. DNS-ID support is required. If using RFC 6186 discovery, SRV-ID
support is required and the email domain is also a reference identifier.
URI-ID must not be used; CN-ID may be used for backward compatibility. A
wildcard is allowed only as the whole leftmost DNS label. For a manually
configured service, the reference may be the email domain and/or the
connection hostname without CNAME canonicalization. Providers generating
CSRs must include DNS-ID for service hostnames and SRV-ID for services
discovered with SRV; the document recommends the email domain DNS-ID and
CN-ID for compatibility. Multi-domain hosting therefore needs SNI,
certificates covering domains/services, or another documented identity
strategy.

RFC 5034's normative dependencies include RFCs 1939, 2119, 2449, 2595, 3454,
4013, 4234, 4422, 4616, and 4648. Its security profile also cites RFC 4752
for GSSAPI and RFC 3206 for POP response codes. RFC 4422 references older
RFCs 2119, 2434, 3454, 4013, and 4234, among others. RFC 4616 references
RFCs 2119, 3454, 4013, 4234, 4346, and 4422. RFC 7817 relies on RFCs 1939,
2119, 3207, 3501, 4985, 5234, 5280, 5804, 6125, and 6186. Follow up on
current replacements and errata, especially BCP 14 (RFC 8174), ABNF (RFC
5234), IANA policy (RFC 8126), the current TLS guidance, StringPrep/SASLprep,
Base64 (RFC 4648), certificate path validation, and service identity
matching. RFC 7817 cites RFC 6125; check its current replacement and
applicability before freezing the identity-verification profile. RFC 5034
and RFC 4616 cite TLS 1.1-era documents; use the RFC 8314 TLS policy and
current TLS versions rather than those historical references as the security
baseline.

Authentication and identity conformance tests should cover AUTH only in the
correct state, supported-mechanism advertisement before and after STLS,
unknown and disabled mechanisms, valid/invalid/empty initial responses,
malformed Base64 and padding, cancellation, mechanism-specific large
challenge bounds, SASLprep failure and identity mapping/authorization, AUTH
replay after success, and transport closure on security-layer framing or
integrity errors. Test that PLAIN is rejected on cleartext POP3 and succeeds
only over protected STARTTLS or implicit TLS with correct certificate
validation. Client identity tests should include valid DNS-ID, SRV-ID,
CN-ID compatibility, wrong hostname, wrong email-domain identity, wildcard
edge cases, expired/untrusted chains, missing required identity types, and
SNI across hosted domains.

Review limits: full texts for these four RFCs and their RFC Editor errata
pages were checked. Their entire dependency graph, replacement RFCs,
registry state, mechanism-specific security properties, and interoperability
results have not all been reviewed. POP3 AUTH/SASL/TLS conformance remains
open until those items and test evidence are recorded.

## ABNF and normative keyword findings

The full texts of [RFC 5234](https://www.rfc-editor.org/rfc/rfc5234),
[RFC 7405](https://www.rfc-editor.org/rfc/rfc7405),
[RFC 2119](https://www.rfc-editor.org/rfc/rfc2119), and
[RFC 8174](https://www.rfc-editor.org/rfc/rfc8174) were reviewed with their
RFC Editor errata pages. RFC 5234 obsoletes RFC 4234; RFC 7405 updates RFC
5234 with `%s` case-sensitive and `%i` case-insensitive quoted literals
(unprefixed ABNF literals remain case-insensitive). RFC 5234 verified
technical errata 2968 and 3076 correct ambiguities in the ABNF meta-grammar;
consume the verified grammar corrections when parsing ABNF itself. Held
errata 2820 (prose-value wording), 2914 (explain recursion), 6172 (editorial
“character sets”), and 6173 (infinity is not decimal) are not normative
changes and are not adopted. Six errata are rejected. RFC 7405 has one
rejected erratum.

ABNF defines syntax only: it does not insert implicit whitespace, define
character encoding, or settle semantic constraints. Parse concatenation,
alternative, ranges, repetition, options, comments, and precedence exactly
as specified; protocol-specific whitespace must be explicit. Its core rules
are 7-bit ASCII-oriented and include important traps such as `LWSP` allowing
whitespace-only lines (explicitly discouraged for mail headers), `OCTET`
including NUL, and `CHAR` excluding NUL. Apply each consuming RFC's own
encoding and grammar semantics rather than assuming all ABNF is ASCII text.

RFC 2119 and RFC 8174 define normative-keyword interpretation; RFC 8174
updates 2119 by permitting uppercase key words to carry requirement meaning
in documents that include the specified boilerplate. The RFC-specific
boilerplate determines whether that convention applies. Current status of
errata and downstream RFC use still needs review for each implemented
protocol.

## Sieve base language findings

The full text of [RFC 5228](https://www.rfc-editor.org/rfc/rfc5228) and its
RFC Editor errata page were reviewed. RFC 5228 obsoletes RFC 3028 and has
one verified editorial erratum, 5579, correcting the example suffix from
`100k` to `100K` to match the grammar. It has been updated by RFCs 5229,
5429, 6785, and 9042; those extensions and their current dependencies still
need individual review before selection.

RFC 5228's normative references include RFC 4234 for ABNF, RFC 2822 for
message format, and RFC 2821 for SMTP. Their current successors are RFC 5234,
RFC 5322, and RFC 5321, respectively; interpret requirement keywords using
BCP 14 as clarified by RFC 8174. Comparator behavior additionally depends on
RFC 4790 and its registered collation profile, which remains part of the
selected-extension dependency review.

RFC 5228 section 5.7 specifies the Sieve `header` test as `header
[COMPARATOR] [MATCH-TYPE]`; the comparator tag precedes the match-type tag.
The Procmail preview emits `:comparator` before `:is` or `:contains` and has
regression coverage for both case-insensitive and case-sensitive comparisons.

The base language is intentionally not Turing-complete: no loops, functions,
or shell execution. Scripts run at final delivery. Tokens are case-insensitive
except string data and capability names; CR and LF are permitted only as
CRLF, and NUL is forbidden. The interpreter must implement the specified
lexical grammar and semantic checks, including unique tagged arguments,
`require` before non-require commands, and fail closed for unknown or
unrequired capabilities. At least 15 nested command blocks and test lists
must be supported. Minimum base tests include address, allof, anyof, exists,
false, header, not, size, and true; envelope is a SHOULD. Keep, discard,
redirect, and fileinto semantics include implicit keep, mailbox uniqueness,
null reverse-path preservation on redirect, redirect-loop detection, and
bounded/logged redirects. On script errors, stop processing, notify the user
with actions already taken, and perform implicit keep. Scripts and Sieve
management require integrity and access controls because malicious rules
can discard or redirect mail.

For an initial safe profile, implement and advertise only the RFC 5228 base
commands and extensions that have been independently reviewed. Apply
resource limits and parse/validate before performing side effects where
possible; keep delivery atomic or ensure partial actions are reported and
implicit keep behavior is preserved. This is not yet a complete Sieve or
ManageSieve conformance profile: extension selection, updated RFCs, MIME and
message syntax dependencies, IANA capability inventory, error mapping, and
test evidence remain open.

## Sieve variables extension findings from RFC 5229

The full text of [RFC 5229](https://www.rfc-editor.org/rfc/rfc5229) and its
RFC Editor record were reviewed. RFC 5229 updates RFC 5228; RFC 5173 updates
RFC 5229. Verified technical erratum 5015 corrects `fileinfo` to `fileinto`
in an example. Implementations must use the defined RFC 5228 `fileinto`
action.

RFC 5229 adds the `variables` capability, variable expansion in strings, the
`set` action, and match-variable behavior for `:matches`. Expansion is a
single pass; variable names are case-insensitive, unknown references expand
to the empty string, and match variables are populated only by a successful
matching test. Wildcard captures are non-greedy, `${0}` is the complete
matched value, and skipped short-circuit tests must not change captures.
Backslash and encoded-character processing precede substitution. `set`
names are literal script-local names and cannot overwrite match variables;
setting a variable does not alter implicit keep. Modifier precedence and
duplicate modifiers follow the RFC's defined rules.

An implementation claiming this capability must support at least 128
distinct variables, 32-character names, and 4000-character values; it must
support `${1}` through `${9}` and treat unsupported larger capture indices
as syntax errors. Case conversion is ASCII-only and `:length` counts
characters. Variable contents may originate in hostile messages and must
not be treated as trusted authorization data. The extension has not been
selected or implemented; these findings do not establish Sieve conformance.

## Sieve rejection extensions findings from RFC 5429

The full text of [RFC 5429](https://www.rfc-editor.org/rfc/rfc5429) and its
current RFC Editor errata record were reviewed. RFC 5429 updates RFC 5228
with the `reject` and `ereject` capabilities. Its one erratum, 5159, remains
held for document update; it corrects `non-US-ACSII` to `non-US-ASCII`. Do
not treat a held erratum as an adopted change.

Both actions cancel implicit keep and may execute at most once in a script;
they are incompatible with `vacation`, and combinations with delivery
actions are not recommended. `ereject` requires protocol refusal when
possible, preferring SMTP/LMTP 5xx, then a DSN only when a non-empty,
plausibly valid return path is available. SMTP with mixed accepted and
refused recipients must accept the message and generate per-recipient DSNs;
LMTP can reject per recipient. `reject` preserves its UTF-8 reason and
typically uses an MDN, but protocol refusal is allowed only under RFC 5429's
ASCII/UTF-8-negotiation and recipient-count conditions. Never silently
upgrade a stored `reject` script to `ereject`. Rejection reports must obey
DSN/MDN standards and avoid backscatter to forged or empty return paths.

Protocol replies must be valid multiline SMTP/LMTP responses within line
limits, and use Enhanced Status Codes when supported. The RFC recommends
5.7.1 (or 5.7.0) and permits a temporary 4xx on the first attempt to defer
disclosing rejection details. Normative dependencies include RFCs 2033,
2034, 2119, 3462, 3464, 3629, 3798, 5228, 5230, and 5321; their current
updates and errata must be reviewed for a selected implementation profile.
Neither capability has been selected or implemented; these findings do not
establish Sieve, SMTP, LMTP, DSN, or MDN conformance.

## IMAP event processing through Sieve from RFC 6785

The full text of [RFC 6785](https://www.rfc-editor.org/rfc/rfc6785) and its
RFC Editor errata search were reviewed; no matching errata were found. RFC
6785 updates RFC 5228 and defines the `imapsieve` IMAP and Sieve
capabilities. Advertising the IMAP capability claims conformance to the
specification. It requires IMAP Metadata (RFC 5464), Sieve Environment
(RFC 5183), IMAP4flags (RFC 5232), and ManageSieve (RFC 5804).

Applicable APPEND, COPY, and message-flag changes invoke one Sieve
execution per affected message. Flag changes made by a flag-triggered
script must not create an execution loop; script actions themselves are not
new IMAP events. Mailbox metadata selects a single script, preferring the
mailbox entry over the server-wide entry; an empty or unusable selected
mailbox script does not fall back to the server script. IMAP events alter
Sieve action semantics: messages are immutable; `fileinto` creates a
separate copy, and envelope tests, `reject`, `ereject`, and `vacation` are
not applicable and must fail at runtime. `imap.cause`, `imap.mailbox`,
`imap.changedflags`, `imap.user`, and `imap.email` must expose the event
context as specified. Redirecting user-appended or flag-changed content can
send drafts or other unexpected content off-site, so user controls and
script review must make these side effects clear.

RFC 6785 is written against IMAP4rev1 (RFC 3501); compatibility with the
selected IMAP4rev2 profile and current updates to its normative dependencies
is still unverified. The extension is not selected or implemented. These
findings do not establish IMAP, Sieve, metadata, or ManageSieve conformance.

## Stable mailbox targets in Sieve from RFC 9042

The full text of [RFC 9042](https://www.rfc-editor.org/rfc/rfc9042) and its
RFC Editor errata search were reviewed; no matching errata were found. RFC
9042 updates RFC 5228. It adds the required `mailboxid` capability, the
`:mailboxid` argument to `fileinto` and FCC, and the `mailboxidexists`
test, using the stable OBJECTID defined by RFC 8474.

`:mailboxid` selects a matching mailbox in the user's personal namespace;
if no mailbox matches, `fileinto` uses its ordinary mailbox-name behavior.
With `:create`, creation uses the name argument and the server generates a
new ID; Sieve must never create a mailbox with a caller-specified ID. The
test succeeds only when every supplied ID exists and the script user may
deliver to it; it does not promise quota capacity or successful delivery.
`:mailboxid` cannot be combined with `:specialuse`, including on FCC.
Variable expansion in IDs is allowed only when RFC 5229 is enabled. The
feature depends on coherent server-generated mailbox IDs, namespace and
authorization semantics, and the related FCC, mailbox, special-use, and
ACL extensions.

Normative references include RFCs 2119, 2342, 5228, 5234, 8174, 8474, and
8580; the specification also relies on RFCs 3501 and 4314 for fallback
mailbox access semantics and interacts with RFCs 5490 and 8579. Their
current applicability and updates must be reviewed for the selected IMAP
profile. The capability is not selected or implemented; these findings do
not establish Sieve, IMAP OBJECTID, FCC, ACL, or mailbox conformance.

## Automatic email responses and Auto-Submitted from RFC 3834

The full text of [RFC 3834](https://www.rfc-editor.org/rfc/rfc3834) and its
RFC Editor errata record were reviewed on 2026-12-17. Verified technical
erratum 223 corrects `>From` to `From` in Section 4. RFC 5436 updates RFC
3834; its `auto-notified` keyword is the Sieve notification-specific
extension.

An automatic responder must not answer every received message blindly.
Suppress responses to messages with `Auto-Submitted` other than `no`, avoid
spam, malware, null senders/recipients, loops, amplification, and disclosure
of personal information, and rate-limit repeated responses. Personal and
group responders should answer at most one address per message and should
send brief plain-text content without significant original-message content.
After delivery, personal/group responses target the message's Return-Path,
not From, Sender, or Reply-To; a missing Return-Path is a delivery-system
error, not a reason to guess. Responses should identify an accountable
operator, use a current Date, and use an appropriate envelope sender (often
null) with `NOTIFY=NEVER` when DSN is supported. Use DSNs for transport
delivery status and MDNs for post-delivery disposition instead of inventing
an automatic-response format for those cases.

`Auto-Submitted` occurs at most once. `auto-generated` SHOULD identify
periodic or automatic messages that are not direct responses; it MUST NOT
label a direct response, a manually generated message, or a DSN/MDN. Direct
automatic responses SHOULD use `auto-replied`; it MUST NOT label manual or
periodic non-response messages, and MAY label DSNs/MDNs. RFC-defined
extensions may add other registered keywords, including RFC 5436's
`auto-notified` for Sieve mail notifications. AI.md line 38936 requires
`auto-generated` on every notification and system email, which conflicts
with these distinct RFC-defined cases and must be resolved in the template.

Normative references include RFCs 2119, 2045, 2047, 2231, 2234, 2434,
2822, and 3461; use their current successors where applicable, including
RFC 5322 for message format, RFC 5234 for ABNF, and RFC 5226 for IANA
policy. RFC 3834 is guidance for automatic responders, not a replacement
for DSN, MDN, SMTP, or message-format specifications. The end-to-end
responder profile remains unimplemented and unverified.

## Sieve vacation responses from RFC 5230

The full text of [RFC 5230](https://www.rfc-editor.org/rfc/rfc5230) and its
current RFC Editor errata record were reviewed. Verified technical erratum
2035 adds guidance to choose the recipient address visible in To/Cc when the
script owner has multiple addresses; erratum 6294 adds the missing semicolon
to the `:mime` example. RFC 5230 has no `Updates` header; its RFC 2821/2822
references must be read with current SMTP and message-format standards.

The `vacation` action may execute only once per script and must leave
implicit keep in effect. Response suppression is keyed by recipient and
response identity, where identity is `:handle` or the action parameters;
with `variables`, variable expansion must not alter this tracking key. A
site may bound the response interval, but its minimum must be positive and
its maximum (if set) must exceed seven days and should exceed 30 days;
the default is seven days or the site's larger minimum. Retained tracking
must accommodate at least
1000 prior responses and should evict oldest entries first.

Do not answer messages unless the recipient is addressed in To/Cc/Bcc or
Resent-* fields, using known, envelope, or explicitly listed user addresses
to establish ownership. Implementations must suppress responses to
implementation-defined daemon addresses and should suppress replies to
mailing-list headers and messages with Auto-Submitted other than `no`.
Vacation replies target the original envelope sender. A generated reply
SHOULD use null MAIL FROM and `NOTIFY=NEVER` when DSN is available; apply
RFC 3834 anti-loop and address-validity guidance before sending. Generated
responses SHOULD include `Auto-Submitted: auto-replied`, `In-Reply-To`, and
an updated `References`, with a default
`Auto: ` subject and valid RFC 2047 encoding for non-ASCII subjects.
`:mime` bodies must be valid MIME and 8-bit header material should be
rejected. Normative dependencies include RFCs 2045, 2047, 2119, 2822,
3461, 3834, 5228, and 5229; current message-format and SMTP replacements
must be applied. The capability is not selected or implemented; these
findings do not establish Sieve, SMTP, MIME, or autoresponder conformance.

## Sieve relational comparisons from RFC 5231

The full text of [RFC 5231](https://www.rfc-editor.org/rfc/rfc5231) and its
RFC Editor errata search were reviewed; no matching errata were found. RFC
5231 obsoletes RFC 3431 and defines the `relational` capability with `:value`
and `:count` match types. It has no `Updates` header.

`:value` performs relational string comparisons only with comparators that
return sort information; where multiple message values and keys exist, any
matching pair makes the test true. `:count` counts parsed mailbox entities
for address tests, address elements for envelope tests, and header-field
instances for header tests; multiple named fields are summed. The envelope
`to` count must reveal only the current user's delivery, and the envelope
`from` count is zero for an empty reverse path and one otherwise. Implement
` :count` SHOULD be used with numeric comparators; the extension requires
`i;ascii-numeric` support for at least 32-bit unsigned integers. It does not
change implicit keep or message actions.

The RFC cites RFC 4234 for ABNF; RFC 5234 supersedes that grammar reference.
It also cites RFC 2822, superseded by RFC 5322, RFC 4790 for comparator
collation, and RFC 5228. Verify current collation-registry behavior and
message address parsing when defining the selected Sieve profile. The
capability is not selected or implemented; these findings do not establish
Sieve or comparator conformance.

## IMAP flag handling in Sieve from RFC 5232

The full text of [RFC 5232](https://www.rfc-editor.org/rfc/rfc5232) and its
RFC Editor errata record were reviewed. Verified editorial errata 4952 and
4953 correct the extended example: remove an invalid single-test `anyof`
and use `removeflag` instead of an undefined `remove` action. RFC 5232 has
no `Updates` header and defines the `imap4flags` capability; conformant
implementations must implement `setflag`, `addflag`, `removeflag`, `hasflag`,
and the `:flags` argument for `keep` and `fileinto`.

Flag lists are case-insensitive sets. Empty entries are ignored; space-
delimited strings accept repeated spaces and trim surrounding spaces.
Implementations should validate names against the current IMAP flag grammar;
invalid or non-settable system flags (including `\Recent`) must be ignored.
Actions mutate either a script-local named variable (only when RFC 5229
`variables` is required) or the internal default flag set. `setflag` replaces
the set, `addflag` unions it, and `removeflag` removes all matching values;
ordering and case preservation are unspecified. The internal set applies to
implicit keep, while explicit `:flags` overrides it; where duplicate
elimination applies across multiple keep/fileinto actions, the last flag set
wins. A store that cannot persist a requested flag must ignore it without
failing the Sieve action.

`hasflag` defaults to case-insensitive `:is` matching. With RFC 5231
`relational`, `:count` counts distinct flags (summing counts across named
variables). These actions may affect only the message currently processed;
they must never mutate unrelated messages in the store. RFC 5232 is defined
against IMAP4rev1 RFC 3501; assess the current IMAP4rev2 flag model and
applicable updates before selecting it. The extension is not selected or
implemented; these findings do not establish Sieve or IMAP conformance.

## Sieve subaddress comparisons from RFC 5233

The full text of [RFC 5233](https://www.rfc-editor.org/rfc/rfc5233) and its
current RFC Editor errata record were reviewed. RFC 5233 obsoletes RFC 3598.
Verified editorial erratum 3079 corrects the diagram's syntactic address
part from `:local-part` to `:localpart`; rejected erratum 1331 proposes that
same spelling change in prose, but `:localpart` is the defined RFC 5228
keyword. The capability is `subaddress`; the RFC has no `Updates` header.

Address-only tests may use `:user` to select the local-part user component
and `:detail` for the site-specific detail component. Without a detail
component, `:user` means the whole local part and `:detail` does not match;
an explicitly empty detail is a valid empty value. The delimiter and split
rules must match the enclosing mail system. If the separator occurs more
than once, splitting is implementation-defined and depends on that format.
The extension warns that envelope `to` is generally the reliable target
address for routing to a recipient, while examining foreign addresses can
produce inconsistent or incorrect results. Do not invent a universal
separator or apply this parsing to addresses unless it matches Postelyra's
configured address semantics.

RFC 5233 normatively references RFCs 2119, 2822, and 5228; RFC 2822 is
obsoleted by RFC 5322. Current address syntax and the Sieve base address
parts must be used. The extension is not selected or implemented; these
findings do not establish Sieve or email-address conformance.

## Portable spam and virus scores in Sieve from RFC 5235

The full text of [RFC 5235](https://www.rfc-editor.org/rfc/rfc5235) and its
RFC Editor errata search were reviewed; no matching errata were found. RFC
5235 obsoletes RFC 3685 and defines `spamtest`, `spamtestplus`, and
`virustest`; it has no `Updates` header. These tests expose normalized,
implementation-specific scanner results through portable Sieve comparisons.
They do not define spam classification, virus detection, scanner quality,
training, or a learning algorithm.

`spamtest` uses scores 0 through 10: zero means not tested or unknown, one
means clear, two through nine indicate increasing likelihood, and ten means
definitely spam. With `spamtest :percent`, the scale is 0 through 100; zero
represents clear, untested, or unknown, and 100 means definitely spam. The
`:percent` tag requires the `spamtestplus` capability. `virustest` uses
zero through five: zero is untested/unknown, one has no known virus, two
means the virus was replaced with harmless content, three means cured, four
means possibly infected, and five means definitely contains a known virus.
Numeric threshold comparisons require RFC 5231 `relational` support; the
`:count` match type distinguishes a test result from an unperformed or
unknown test. Optional descriptive score text is implementation-specific
and breaks script portability when relied upon.

Implementations SHOULD ensure that scores only reflect legitimate checks;
private result headers must be protected against sender/intermediary
spoofing. Keep virus signatures current, and do not present `virustest` as
a guarantee that all malware is detected or removed. Normative dependencies
are RFCs 2119, 4790, 5228, and 5231. The capability and its score mappings
are not selected or implemented; these findings do not establish Sieve,
scanner, or malware-detection conformance.

## Date and repeated-field tests in Sieve from RFC 5260

The full text of [RFC 5260](https://www.rfc-editor.org/rfc/rfc5260) and its
current RFC Editor errata record were reviewed. Verified technical erratum
1836 corrects the Appendix A routines to calculate Modified Julian Dates;
erratum 6349 removes a stray comma from the index example. RFC 5260 defines
the `date` and `index` capabilities and has no `Updates` header.

`date` parses a date-time from a named message header and returns false for
missing, syntactically invalid, or calendar-invalid dates. Implementations
MUST extract a value that occupies the entire field or follows a semicolon;
when multiple values are present, the last one SHOULD be used. By default,
only the first matching field is considered. `:zone` shifts to a numeric
UTC offset in RFC 2822 `+HHMM`/`-HHMM` form, `:originalzone` retains the
parsed offset, and omitting both uses the server's local zone. Combining
`:zone` and `:originalzone` is an error. Supported date parts include
calendar fields, Modified Julian Day, time, restricted ISO 8601, `std11`,
zone, and weekday; comparator choice depends on the part. A relational
`:count` is one only for an existing, valid date field.

`currentdate` tests the execution time, and every such test in one script
MUST use the same instant. The `index` capability adds `:index` and `:last`
to header, address, and date tests. Indexing counts separate header fields,
not addresses within one field; `:last` without `:index` is an error. When
multiple field names are supplied, occurrences are counted in the specified
name order. Date and address headers can be forged; trust locally inserted
Received fields more than sender-supplied Date fields. `currentdate` also
makes rule behavior time-dependent and harder to analyze.

Normative references include RFCs 2119, 2822, 3339, 5228, 5231, and 5234;
RFC 2822 is obsoleted by RFC 5322, and RFC 5234 has update RFC 7405. Check
current calendar, message syntax, comparator, and grammar dependencies for
the selected profile. Neither capability is selected or implemented; these
findings do not establish Sieve date parsing or header conformance.

## IMAP LIST-EXTENDED from RFC 5258

The full text of [RFC 5258](https://www.rfc-editor.org/rfc/rfc5258) and its
RFC Editor errata search were reviewed on 2026-12-17; the current search
reports no matching errata. RFC 5258 obsoletes RFC 3348 and updates RFC 2193.
It defines the `LIST-EXTENDED` capability, extended LIST syntax for multiple
patterns, selection and return options, and extended LIST response data.
Clients must not send options the server has not advertised; unknown options
receive `BAD`. Servers return at most one LIST response per matching mailbox
name, process all ordinary selection options conjunctively, and must not let
return options add mailbox names.

The base options include `SUBSCRIBED`, `REMOTE`, `RECURSIVEMATCH`, and
`CHILDREN`; `RECURSIVEMATCH` requires a base selection option. Servers must
support `CHILDREN`, accurately compute `\NonExistent` and `\Subscribed`
where required, and account for the implied attributes `\NoSelect` and
`\HasNoChildren`. `CHILDINFO` is returned only when requested through
`RECURSIVEMATCH`. Clients must ignore unknown response attributes and
extended fields. Selection and response grammar, multiple patterns,
nonexistent subscribed names, and recursive parent results need dedicated
interoperability coverage.

RFC 6154's `SPECIAL-USE` selection/return options extend this protocol and
require capability negotiation; RFC 6154 separately defines optional
`CREATE-SPECIAL-USE`. RFC 5258's legacy normative base is RFC 3501; its
current use with IMAP4rev2 (RFC 9051), including LIST response grammar and
extension negotiation, remains to be established. It also normatively
references RFCs 2193, 5234, 5255, and ACAP RFC 2244. This is research only;
LIST-EXTENDED behavior and its extensions are not claimed implemented or
conformant.

## IMAP special-use mailboxes from RFC 6154

The full text of [RFC 6154](https://www.rfc-editor.org/rfc/rfc6154) and its
RFC Editor errata record were reviewed on 2026-12-17. Erratum 8601, which
proposed an `Updates: 3501` header, is rejected; RFC authors confirmed that
RFC 6154 does not update RFC 3501. The document defines IMAP SPECIAL-USE
mailbox attributes, the optional CREATE-SPECIAL-USE capability, LIST
selection/return options, and the `/private/specialuse` metadata entry.

The standard attributes are `\All`, `\Archive`, `\Drafts`, `\Flagged`,
`\Junk`, `\Sent`, and `\Trash`. Servers may support any subset. A server
supporting LIST-EXTENDED special-use selection/return must advertise
`SPECIAL-USE`; CREATE with a `USE` parameter is optional and must be advertised
separately as `CREATE-SPECIAL-USE`. Clients must not send `USE` unless that
capability is advertised. If a special-use CREATE cannot be honored, the
server must fail the CREATE without creating the mailbox and should return
`USEATTR` when the attribute is unsupported or invalid. If metadata can
change special-use values, the server must validate changes consistently
with CREATE and internal assignment rules rather than blindly accepting
client values. Multiple mailboxes may share an attribute; uniqueness must not
be assumed.

Special-use assignments can trigger automatic delivery or expose private
messages. Shared/public mailbox assignment therefore needs explicit access
and privacy controls. RFC 6154's normative base is RFC 3501, while the current
IMAP profile is RFC 9051; it also depends on RFC 5258 LIST-EXTENDED and RFC
5464 METADATA. Compatibility with IMAP4rev2 and the current LIST extension
profile remains unverified. This is protocol research, not evidence that
Postelyra implements SPECIAL-USE or CREATE-SPECIAL-USE.

## Sieve special-use mailboxes from RFC 8579

The full text of [RFC 8579](https://www.rfc-editor.org/rfc/rfc8579) and its
RFC Editor errata record were reviewed on 2026-12-17. Verified technical
erratum 5877 corrects the final example: it must use `:matches`, rather than
`:contains`, to populate a match variable. RFC 8579 defines the
`special-use` capability, `specialuse_exists`, and the `:specialuse` argument
to `fileinto`; it has no `Updates` header.

`specialuse_exists` succeeds only when every requested special-use attribute
is assigned to an eligible mailbox, and the executing user may deliver to
that mailbox. Without a named mailbox it searches only the user's personal
namespace. `fileinto :specialuse` first looks there for the requested
attribute and otherwise uses the positional mailbox name. If several
mailboxes match, prefer the positional mailbox when it is among them;
otherwise selection is implementation-defined but should remain stable while
assignments do not change. A failure delivering to the selected special-use
mailbox must not trigger fallback delivery to the positional mailbox. When
`:create` creates that default mailbox, the implementation should assign the
requested special-use attribute if its IMAP store supports CREATE-SPECIAL-USE.
The `special-use` Sieve capability is advertised only when both the test and
the `fileinto :specialuse` argument are implemented.

The personal-namespace restriction prevents expensive global mailbox scans
and avoids sending messages unexpectedly to shared/public special-use
mailboxes. The RFC's normative dependencies include RFC 6154 (IMAP SPECIAL-
USE), RFC 5490 (Sieve mailbox status/metadata), RFC 2342 (IMAP NAMESPACE),
RFC 5229 (variables), and RFC 5228. RFC 6154 is now full-text reviewed; current IMAP4rev2 compatibility and
the selected mailbox/permission implementation semantics remain open. This extension is not
selected or implemented; these findings do not establish Sieve, IMAP, or
mailbox-delivery conformance.

## Sieve generated-message filing from RFC 8580

The full text of [RFC 8580](https://www.rfc-editor.org/rfc/rfc8580) and its
RFC Editor errata search were reviewed on 2026-12-17; the current search
reports no matching errata. RFC 8580 defines the `fcc` capability and the
`:fcc` tagged argument, and updates RFCs 5230 and 5435. It allows copies of
generated vacation and notification messages to be filed to a mailbox, with
optional compatible IMAP flags, mailbox creation, and special-use behavior.
For non-mailto notification methods, the filed copy must be MIME-encapsulated
and include the relevant `:message` argument; the method may report whether
FCC is supported through the `fcc` notification capability.

The extension must reject `:fcc` on `reject` and `ereject`, and on actions
that do not generate additional messages. Mailbox existence, naming, and
creation follow the `fileinto` rules; quota failures, storage exhaustion,
and privacy exposure through shared mailboxes need explicit handling. The
RFC's normative dependency RFC 8579 (special-use mailboxes) and the remaining
current dependency/interop matrix need review. FCC is not selected or
implemented, and this does not establish Sieve or mailbox-storage
conformance.

## The mailto URI scheme from RFC 6068

The full text of [RFC 6068](https://www.rfc-editor.org/rfc/rfc6068) and its
RFC Editor errata record were reviewed on 2026-12-17. RFC 6068 obsoletes RFC
2368. Verified technical erratum 7919 removes the blanket requirement to
percent-encode sub-delimiters in addr-specs; encode delimiters when they
actually delimit URI components. Verified editorial erratum 4020 corrects
`obs-NO-WS-CTL`. Held errata 4706, 3265, and 8588 are not adopted; rejected
technical erratum 3491 is not adopted.

A `mailto` URI carries an addr-spec list and optional header fields. Its
address syntax excludes comments, obsolete local-parts, obsolete controls,
and whitespace with no operational meaning. Percent-decode exactly once;
encode required URI-reserved characters before splitting components. For
non-ASCII domain or header values, use UTF-8 octets and percent-encoding;
IDNA conversion applies to domain labels when composing the message.
Repeated header names and duplicate recipients have variable client
behavior and should be avoided. Never emit duplicate singleton fields.

The `body` pseudo-header is for a short first `text/plain` body part, not a
general MIME body; encode line breaks as `%0D%0A`. Percent-decode before
message composition and apply the correct MIME/header encoding afterward.
Ignore originator, date, routing, trace, and MIME fields from the URI. For
Sieve's server-side notification method, also enforce RFC 5436's explicit
unsafe-field list; do not inherit an interactive MUA's permissive behavior.
Validate parsed addresses and fields, reject CR/LF/header injection, constrain
recipient count and message size, and do not let message-controlled variables
choose arbitrary notification destinations. RFC 6068's user-approval
recommendation applies to interactive URI resolution; the RFC 5436 server
method is a separate automated use and must apply its own anti-abuse rules.

RFC 6068 normatively references RFCs 2045, 2047, 2119, 3864, 3987, 5322,
5890, 5891, 3629, 3986, and 5234. Apply current message, ABNF, URI, IDNA,
and internationalized-email requirements; these dependencies and the
server-side parser conformance profile remain open. This review does not
establish a compliant mailto parser or notification implementation.

## Sieve mailto notifications from RFC 5436

The full text of [RFC 5436](https://www.rfc-editor.org/rfc/rfc5436) and its
RFC Editor errata search were reviewed on 2026-12-17; the current search
reports no matching errata. RFC 5436 defines the mandatory `mailto` method
for RFC 5435's `enotify` extension and updates RFC 3834. It uses the mailto
URI scheme defined by RFC 2368, which RFC 6068 later obsoleted; review RFC
6068 and RFC 3834 before choosing current URI and automatic-response
behavior.

The method creates a new notification message. It must prevent notification
loops, include `Auto-Submitted: auto-notified` with at least one required
`owner-email` or `owner-token` parameter, ignore unsafe URI headers such as
`from`, `received`, `auto-submitted`, `date`, and `message-id`, and generate
fresh message identity and date fields. Empty-envelope trigger messages must
produce notifications with empty envelope senders. Once initially submitted,
a notification must not be resubmitted; normal SMTP submission retries may
occur before that point. Avoid duplicate notifications and provide operators
with controls to respond to abuse and disable problematic scripts. The body,
subject, and recipients are derived according to the method's mailto
semantics, with confidentiality and unsolicited-recipient risks requiring
careful limits.

AI.md currently mandates `Auto-Submitted: auto-generated` for every system
and notification email (line 38936), which conflicts with RFC 5436's required
`auto-notified` value. RFC 5436 also requires owner identification parameters;
resolve this policy in the template before claiming standards conformance.
The method is not selected or implemented; these findings do not establish
Sieve notification conformance.

## Sieve notifications from RFC 5435

The full text of [RFC 5435](https://www.rfc-editor.org/rfc/rfc5435) and the
RFC Editor errata search were reviewed on 2026-12-17; the current search
reports no matching errata. The RFC defines `enotify`, `notify`,
`valid_notify_method`, `notify_method_capability`, and the `:encodeurl`
modifier for Sieve `set`. Its mandatory `mailto` notification method is
specified separately by RFC 5436, and the RFC Editor record says RFC 8580
updates RFC 5435; both dependencies remain to be reviewed before selecting
notification behavior.

The base action accepts a notification-method URI, optional author,
importance, options, and message. Implementations must validate supported
method URIs, prevent unauthorized `:from` forgery, restrict abuse, detect
loops, log use, correctly percent-encode internally constructed URIs, and
not allow attacker-controlled message data to choose arbitrary notification
destinations. Methods need an origin/tracking mechanism and must define retry,
throttling, duplicate-suppression, URI-parameter, and capability behavior.
RFC 5435 does not define a specific transport beyond requiring `mailto`;
adding other transports requires reviewing their method specifications and
their own security and privacy constraints. Notification methods may not add
new Sieve tags. `notify` does not cancel implicit keep, and failures should
not cause indefinite retries. The extension, its dependencies, and its
security controls are not selected or implemented; these findings do not
establish Sieve notification conformance.

## ManageSieve remote administration findings

The full text of [RFC 5804](https://www.rfc-editor.org/rfc/rfc5804) and its
RFC Editor errata page were reviewed. The page lists verified technical
errata 2655 (quoted-string limit is octets), 7825 (corrects the LOGOUT
response ABNF), and editorial erratum 6345 (corrects literal octet counts
in examples), plus held technical erratum 2635 concerning capability
grammar. Implement the verified corrections and do not apply the held
report without further authority. The RFC defines ManageSieve over TCP,
typically port 4190; it does not amend the Sieve language RFC.

The server advertises IMPLEMENTATION, SIEVE, and VERSION capabilities;
STARTTLS must not be advertised unless TLS is initialized and usable, and
capabilities must be refreshed after TLS and authentication state changes.
The base command state machine permits only AUTHENTICATE, CAPABILITY,
STARTTLS, LOGOUT, and NOOP before authentication. Implement SASL SCRAM-SHA-1
and PLAIN over TLS as required for interoperability, while applying current
SASL/TLS security guidance and never exposing PLAIN without verified TLS.
The RFC's certificate identity text predates RFC 9525 and IDNA2008; use the
current service-identity profile, not its obsolete CN/IDNA2003 fallback.

Implement CRLF-framed commands and exact counted literals, command state,
response codes, capability refresh, script quotas, and UTF-8 script names
without truncation (at least 128 Unicode characters). PUTSCRIPT must validate
before storing, must retain the previous script on failure, and must report
line-specific errors and warnings. CHECKSCRIPT validates without quota
checking. Keep at most one active script; reject deleting it until disabled.
Implement atomic rename/replace semantics, referral handling, unknown-code
tolerance, and the recommended UNAUTHENTICATE extension if advertising it.
Clients must follow SRV `_sieve._tcp` discovery and fallback rules; server
identity validation and no credential downgrade are required.

The complete ManageSieve profile remains open: verify current SASL mechanism
requirements and registry assignments, RFC 5804's obsolete references,
extension capability synchronization, referral authorization, exact limits,
and conformance/interoperability tests before calling it supported.

## URI syntax and reverse-proxy request-target findings

The full text of [RFC 3986](https://www.rfc-editor.org/rfc/rfc3986),
including its URI ABNF, resolution examples, normalization rules, security
considerations, and appendices, was reviewed against the RFC Editor errata
page. RFC 3986 is STD 66; it obsoletes RFCs 2732, 2396, and 1808 and updates
RFC 1738. Its errata are verified technical 2525 and verified editorial
7590; reported technical 9147; held technical 2624, 4547, 4789, 4942, and
5428, held editorial 2033 and 2933; and eight rejected reports. The held
items concern ABNF/core grammar, reference examples/merge behavior, IPv6
host syntax, URI-reference handling, and editorial text; they are not
silently applied. Erratum 9147 remains a reported concern in URI character
classification. Determine applicability to the implemented parsers before
adopting any unverified change.

Parse URI references into scheme, authority, path, query, and fragment
before applying scheme or application semantics; RFC 3986 does not itself
define HTTP request-target processing. Reserved characters delimit syntax
and their percent-encoded forms are not generally equivalent to literal
delimiters. Split components before decoding percent-encoded octets, never
decode twice, and never decode a reserved octet into a delimiter before
the component structure is fixed. Only unreserved percent-encodings can be
decoded without changing generic interpretation. Reject malformed escapes
and unexpected encoded NULs; avoid normalizing reserved escapes or changing
path bytes when proxying, because that can change routing semantics.

Dot-segments are complete path segments, not arbitrary `.`/`..` substrings.
RFC 3986 removes them during reference resolution and defines a specific
remove-dot-segments algorithm. For the reverse proxy, inspect the HTTP
request-target under RFC 9110/9112 before dialing and preserve its original
path and query as IDEA.md requires. A decoded/canonicalized copy may be used
for security checks only when its interpretation is consistent with the
upstream; reject ambiguous forms that could make the proxy and upstream
select different resources. Test literal and percent-encoded dot segments,
slashes, backslashes, repeated percent encoding, malformed `%` sequences,
and query strings containing `/../` or `/./`.

Authority parsing must distinguish userinfo, host, and port; do not use a
string-prefix check on the authority or a user-supplied host. Bracketed
IPv6 literals, four-octet decimal IPv4, registered names, empty/default
ports, and internationalized names require explicit handling. Reject
userinfo on proxy upstream URLs. Convert IP literals to numeric addresses
before access-policy checks; do not trust textual prefixes or permissive
system parsers that accept octal, hex, short, or single-number IPv4 forms.
RFC 3986 also warns against dereferencing arbitrary well-known service
ports and against percent-decoding protocol delimiters before forwarding.

Generic syntax normalization lowercases scheme/host, uppercases percent
hex digits, decodes unreserved octets, and removes dot-segments; scheme
normalization may remove default ports or normalize an empty path. These
normalizations are comparison guidance and must not silently rewrite the
end-to-end request-target in this product. The HTTP proxy still needs full
review of RFC 3986's current normative dependencies and IANA URI-scheme
registry only where the implemented behavior depends on them.

## HTTP reverse-proxy RFC findings

The RFC Editor full texts for [RFC 9110](https://www.rfc-editor.org/rfc/rfc9110),
[RFC 9112](https://www.rfc-editor.org/rfc/rfc9112),
[RFC 9113](https://www.rfc-editor.org/rfc/rfc9113), and
[RFC 7239](https://www.rfc-editor.org/rfc/rfc7239) were reviewed, including
the message, routing, forwarding, framing, error-handling, security, IANA,
and appendix material relevant to a reverse proxy. RFC 9110 is Standards
Track STD 97; it obsoletes RFCs 2818, 7230–7233, 7235, 7538, 7615, and 7694,
and updates RFC 3864. RFC 9112 is Standards Track STD 99 and obsoletes RFC
7230. RFC 9113 is Standards Track and obsoletes RFCs 7540 and 8740. RFC 7239
is Standards Track; its header does not list an obsoletes or updates
relationship.

RFC Editor errata searches found the following entries. RFC 9110 has six
Verified errata (7105, 7109, 7138, 7306, 7419, 8268) and eight Rejected
(7107, 7530, 7599, 7870, 8138, 8459, 9162, 9164). Verified corrections
include Accept media-range example values (7138), optional whitespace in
range syntax (7306), the Accept-Charset reference (7419), and a missing
change-history note on absolute-form precedence (8268). RFC 9112 has two
Verified errata (7744, 8284) and three Rejected (7214, 7633, 9284). Erratum
8284 restores the change note that an absolute-form request target takes
precedence over Host. RFC 9113 has Verified erratum 7013 (a DATA-frame
terminology correction) and Held for Document Update erratum 9175 (OPTIONS
with query and empty path in `:path` mapping). RFC 7239 has Reported errata
5067 and 5275, and Rejected erratum 7973. The two reported items concern
the definition of proxy and Forwarded list ABNF; they are not treated as
verified changes. Recheck entries and dispositions when the final profile
is frozen.

### Normative protocol constraints

**Routing and authority.** HTTP identifies a target resource from the
request target and authority. HTTP/1.1 clients must send Host; servers must
reject requests with no Host, duplicate Host lines, or invalid Host values
with 400. An intermediary must parse request-target forms correctly. When
the inbound request uses absolute-form, the proxy uses that target and
ignores any received Host, then generates Host from the target when
forwarding. Origin-form requests route using their authority/Host. HTTP/2
uses `:authority` as the request authority; an HTTP/2 recipient must not
substitute Host when `:authority` is present. A forwarding intermediary
must construct a correct `:authority` from trusted target information.
Reject malformed or contradictory authority rather than trying alternate
parses. HTTP semantics also define 421 Misdirected Request for a server
that cannot serve the target authority.

For this project’s reverse proxy, route only after validating the
normalized inbound authority against an exact configured and verified
FQDN. The configured upstream is selected from that route record, never
from a caller-controlled URL, path, Host-derived network address, or
forwarded field. Confirm that upstream redirects or response fields do
not mutate the selected route or trigger a new server-side dial.

**Hop-by-hop and end-to-end fields.** RFC 9110 requires a proxy to forward
unrecognized fields unless they are named by Connection or are
specifically configured for blocking/transformation. Before forwarding,
an intermediary must parse Connection and remove every field it names
and Connection itself; fields carrying connection-specific information
must be removed or replaced. A proxy must append an appropriate Via
entry to each inbound request. Repeated field values must retain their
original order. Preserve Set-Cookie as separate lines; it is not a
comma-list field. Unknown end-to-end fields, including extension fields,
are passed through unless an explicit policy names them.

RFC 9113 prohibits HTTP/2 connection-specific fields such as Connection,
Keep-Alive, Proxy-Connection, Transfer-Encoding, and Upgrade. The only
exception is `TE: trailers` in an HTTP/2 request. On HTTP/1.x to HTTP/2
conversion, the intermediary must remove connection-specific fields and
the fields nominated by Connection. Do not forward HTTP/1 chunk framing
as an HTTP/2 field. Reconstruct each protocol’s framing while retaining
message content and trailer semantics where valid.

**Framing, streaming, and method semantics.** HTTP/1.1 parsing is over
octets, not decoded Unicode. Invalid request lines and dangerous
whitespace before headers must not be ambiguously repaired and forwarded;
malformed requests should be rejected with 400 and the connection
closed. A server must reject conflicting Transfer-Encoding and
Content-Length framing or safely apply the RFC-defined handling; it must
not forward an ambiguous message. If forwarding a message with invalid,
conflicting, or multiple Content-Length values, do not leave the next
hop to interpret a different boundary. Chunked coding must be decoded
correctly; chunk extensions can be ignored if unknown. A proxy that
decodes or re-encodes transfer coding must keep the message content and
trailers consistent. Remove prohibited trailer fields and never merge
trailers into headers unless the field’s semantics explicitly permit it.

HTTP/2 content is carried by DATA frames, terminated by END_STREAM, and
can be streamed independently per stream under stream and connection
flow control. Frame and header-block sequences must be validated; a
malformed message must not be forwarded. Respect peer concurrency and
flow-control limits, bound header-block/frame processing and buffering,
and use stream errors versus connection errors as the protocol defines.
HTTP/2-to-HTTP/1.1 translation must correctly map `:method`, `:scheme`,
`:authority`, and `:path`; preserve interim responses, trailers, and
content; and not confuse stream termination with a body length.

HTTP intermediaries must send their own HTTP version in forwarded
HTTP/1.x messages rather than blindly copying the inbound version.
Proxies must not change the absolute-path or query when forwarding a
request. A proxy must not transform response content; request content
transformation is also restricted. An implementation that streams bodies
should propagate backpressure and cancellation, and stop reading/writing
when either side cancels or times out instead of buffering entire bodies.

**Forwarded metadata.** RFC 7239 defines `Forwarded` as optional and
sensitive. It is for requests, not responses; a proxy may remove all
incoming Forwarded fields, but if it updates them it must correctly
handle multiple field lines. It describes a list of proxy-added elements
in order; parameters `by`, `for`, `host`, and `proto` have specified
meanings. IPv6 and address-plus-port identifiers need quoting. An
obfuscated identifier must start with `_`; random per-request identifiers
are recommended unless stable identity is necessary. RFC 7239 explicitly
warns that these fields can disclose client and network information,
and client-supplied values are not proof of origin or trust.

IDEA’s forwarding-header replacement is a stronger local policy than
RFC 7239’s optional append behavior: discard inbound client-supplied
`Forwarded`, `X-Forwarded-*`, and other configured proxy metadata, then
set a new trusted value from the actual peer, matched route, and observed
public TLS connection. Never infer the public scheme from upstream
transport. The upstream must see the original client address only when
policy permits; otherwise use the privacy-preserving Forwarded form.

### Security, limits, and dependencies

The HTTP RFCs require careful protection against request smuggling,
response splitting, malformed framing, authority confusion, protocol
confusion, and resource exhaustion. RFC 9110 does not define a universal
maximum field size; a server must answer oversized request fields with an
appropriate 4xx instead of silently ignoring them. HTTP/2 requires
bounded processing of header blocks and frame state; field-block size
limits are advisory protocol settings, so implementations need their own
hard resource limits. Limits should cover header bytes/count, URI size,
body bytes, concurrent streams, open connections, idle/total duration,
upstream dial and response time, and queued buffering. Return clear
client errors before upstream work where possible, and do not expose
upstream addresses, resolver details, TLS secrets, or raw protocol debug
data to callers.

The current reverse-proxy contract separately requires exact verified
public FQDNs, loopback/RFC1918/IPv6 ULA upstreams, rejection of public and
special-purpose destinations, validation and pinning of resolved IPs on
every dial, and no ambient proxy environment. RFC HTTP semantics do not
define that SSRF policy; tests must prove it at the resolver/dial layer,
including DNS rebinding and mixed public/private answers. The HTTP RFCs
also do not define application authorization, tenant route ownership,
cluster revision/fencing, or audit retention; follow the IDEA contract
and applicable project rules for those.

TLS and name-validation follow-up is required before implementation:
RFC 9110 references RFC 6125 for HTTPS service identity, which was
obsoleted by [RFC 9525](https://www.rfc-editor.org/rfc/rfc9525). RFC 9525
and [RFC 5280](https://www.rfc-editor.org/rfc/rfc5280) have been reviewed
in full for service identity and certificate path validation. For HTTP/2,
RFC 9113 requires TLS 1.2 or later, SNI support, and ALPN protocol
negotiation. RFCs 8446, 8996, and 9325 have been reviewed for TLS 1.3,
deprecation, and general secure-use guidance. RFC 3986's full text and
errata were reviewed; applicability of its reported/held errata and its
current normative dependencies remain open. RFC 7301 (ALPN) and RFC 7239’s
current HTTP field syntax dependencies remain pending. RFCs 5234, 7405,
2119, and 8174 have been reviewed for grammar and normative-keyword
interpretation.
RFC 7239 refers to RFC 7230’s host, list, and Via definitions; use their
current equivalents in RFCs 9110 and 9112 while preserving RFC 7239’s
field-specific syntax. Review IANA HTTP field and ALPN registries for
the final implemented profile; those registry checks and remaining
dependency errata reviews are still open.

### Proposed conformance tests

- Route only exact normalized verified hostnames. Test missing, duplicate,
  invalid, mixed-case, trailing-dot, port-bearing, IDNA, and conflicting
  Host/`:authority`; test absolute-form precedence and reject unknown
  hosts without dialing an upstream.
- Send client-supplied Forwarded, X-Forwarded-For/Host/Proto/Port,
  X-Real-IP, and proxy-auth fields. Verify all configured trust headers
  are replaced from connection and route facts, while unrelated
  end-to-end extension fields and duplicate Set-Cookie lines survive.
- Test Connection with multiple nominated fields, standard hop-by-hop
  fields, unknown field preservation, Via append, field ordering, and
  HTTP/1.1↔HTTP/2 conversion including `TE: trailers` and forbidden
  connection-specific fields.
- Stream large request/response bodies, chunked messages, trailers,
  `Expect: 100-continue`, interim responses, HEAD/204/304 responses,
  cancellation, slow peers, upstream resets, and backpressure. Confirm
  no whole-body buffering and no truncated success response.
- Exercise malformed HTTP/1 request lines, duplicate/conflicting
  Content-Length, Transfer-Encoding plus Content-Length, invalid chunks,
  obsolete folding, invalid trailers, malformed HTTP/2 pseudo-headers,
  mismatched content-length, CONTINUATION ordering, frame limits,
  flow-control errors, and stream/connection resets. Verify rejection
  does not leave a reusable ambiguous connection.
- Confirm POST methods/bodies and path/query bytes retain semantics;
  redirect responses are relayed as responses and never cause the proxy
  to fetch a new target.
- Verify upstream HTTPS certificate chain and DNS/IP identity, SNI and
  ALPN, TLS minimum version, invalid/mismatched/expired certificates,
  and hostname/IP-literal edge cases; keep origin routing independent of
  untrusted DNS answers.
- Resolve routes to loopback/private/ULA, public, special-purpose,
  IPv4-mapped IPv6, mixed public/private, rebinding, and changing DNS
  answers. Assert each dial uses only the validated pinned address, and
  that inherited HTTP_PROXY/HTTPS_PROXY/ALL_PROXY variables cannot change
  the destination.
- Verify configured size, header, timeout, connection, stream, and
  concurrency limits under slowloris and high-volume conditions; confirm
  the health check, authorization, audit events, and cluster route update
  behavior without exposing private upstream details.

Review limit: HTTP/1.1 parser/framing, HTTP semantics and proxy routing,
HTTP/2 framing/flow-control/security, and Forwarded syntax/privacy were
reviewed from the RFC texts. Dependency RFCs listed above, other HTTP
extensions, a complete IANA registry profile, implementation behavior,
and conformance evidence remain open. No compliance claim is made.

## Required planning outputs

- A complete, versioned RFC and extension register with status, relationships,
  and a recorded full-text review for every selected standard.
- A listener-by-listener matrix for SMTP 25/465/587, POP3/POP3S, IMAP/IMAPS,
  Sieve/ManageSieve, TLS policy, authentication, and internationalized mail.
- An explicit protocol conformance profile, including every supported,
  unsupported, and deliberately excluded extension with its rationale.
- A spam-learning design with deterministic feedback handling, privacy and
  poisoning controls, user/organization boundaries, unlearning, and tests.
- A malware-scanning design covering protocol integration, signature updates,
  quarantine, failure handling, and message-delivery safety.
- An enterprise/groupware compatibility profile and a full migration plan for
  configuration, identities, credentials and keys, rules, mailboxes, messages,
  training data, quarantine, service state, cutover, and rollback.
- Conformance, interoperability, security, migration, performance, load, and
  cross-platform verification plans before implementation is considered done.

## Reviewed TLS and certificate-identity dependencies for the HTTP proxy

The current RFC Editor records list [RFC 8446](https://www.rfc-editor.org/rfc/rfc8446)
(`The Transport Layer Security (TLS) Protocol Version 1.3`) as Standards Track,
obsoleting RFCs 5077, 5246, and 6961 and updating RFCs 5705 and 6066. Its
errata page currently lists 16 Verified, 19 Held for Document Update, and 14
Rejected items. The full text, appendices, and the inline verified errata were
reviewed. EID 6139 resolves the SNI recommendation: clients SHOULD send the
`server_name` extension when the server is identified by name. TLS 1.3 is a
recommended preference for the proxy; RFC 9113 separately permits HTTP/2 over
TLS 1.2 or later, so this RFC does not justify claiming that TLS 1.3 is the
only compliant version. A TLS profile still needs the current TLS BCP and
HTTP/2-specific requirements to set its allowed versions and algorithms.

TLS 1.3 requires protocol implementations to follow the handshake, transcript,
key schedule, record protection, alert, and state-machine rules rather than
mixing TLS 1.2 handshake behavior into TLS 1.3. The mandatory-to-implement
cipher suite is `TLS_AES_128_GCM_SHA256`; implementations must support the
mandatory protocol extensions and reject malformed or illegal handshake
sequences. TLS 1.3 removes renegotiation and compression. Certificate
authentication uses the TLS 1.3 Certificate and CertificateVerify messages;
the verifier must validate both the chain and the independently established
reference identity. SNI is the DNS name indication for certificate selection;
the proxy must set it from the configured upstream origin name, not from the
resolved/pinned IP or an untrusted incoming Host field. For client-facing TLS,
SNI selects the configured public certificate for the requested verified FQDN.
The proxy should disable TLS 1.3 0-RTT for proxied application requests unless
it can prove replay safety for the method and operation; replayable requests
must never be accepted as if ordinary TLS application data were replay-proof.

[RFC 9525](https://www.rfc-editor.org/rfc/rfc9525), `Service Identity in TLS`,
is Standards Track and obsoletes RFC 6125. The RFC Editor currently lists one
erratum Held for Document Update and no verified or rejected items. Its full
text was reviewed. A client MUST derive its acceptable reference identifiers
independently of names presented by the peer. For this HTTP proxy, that means
the HTTPS upstream hostname from the validated configured origin remains the
identity to check even when DNS resolution is pinned to an address. Match DNS
names against `subjectAltName` `dNSName`; do not fall back to the certificate
Common Name. Wildcards, if accepted, cover only a complete left-most label.
Convert internationalized names to A-label form for certificate matching.
If the configured origin is an IP literal, require an exact `iPAddress`
subjectAltName octet match; do not treat a textual IP as a DNS name. On
mismatch, an automated client SHOULD terminate with a bad-certificate error;
an override MUST NOT disable the check by default. Do not use reverse DNS,
CNAME targets, the SNI value returned by an untrusted peer, or upstream
redirects to redefine the configured reference identity.

[RFC 5280](https://www.rfc-editor.org/rfc/rfc5280), `Internet X.509 Public Key
Infrastructure Certificate and Certificate Revocation List (CRL) Profile`, is
Standards Track and obsoletes RFCs 3280, 4325, and 4630. The RFC Editor lists
7 Verified, 11 Held for Document Update, and 6 Rejected errata. Its full text,
including the certificate profile, path-validation procedure, CRL profile,
and appendices, was reviewed. RFC 5280 requires X.509 path processing and
defines validation against a configured trust anchor, including signature,
validity interval, basic constraints, key usage, name constraints, policy
processing, and critical-extension handling. Unsupported critical extensions
must cause rejection. Path validation does not itself establish that the
leaf certificate names the intended service; that separate RFC 9525 identity
match is mandatory for upstream HTTPS. Trust anchors are local policy inputs
and are not self-authenticating certificates. Revocation checking is a
separate operational policy and must not be confused with path validation;
the proxy's certificate policy must explicitly decide how CRLs/OCSP are
obtained, freshness is enforced, and unavailable status affects the request.
Do not silently accept an invalid chain or identity on revocation-network
failure.

### Concrete TLS and identity conformance tests

- Complete client-facing handshakes for each configured public FQDN and
  verify SNI selects the matching certificate, full chain, and supported
  protocol. Unknown/missing SNI and mismatched certificate names must fail
  closed or receive the explicitly configured default certificate without
  reaching an application route.
- For configured HTTPS upstreams, verify the expected origin DNS name is
  sent in SNI and checked against SAN even when dialing a pinned private IP.
  Reject trusted-chain certificates with wrong DNS SAN, CN-only names,
  expired/not-yet-valid dates, invalid signatures, unsuitable EKU/key usage,
  invalid constraints, and unsupported critical extensions.
- Test wildcard matching at one label only, IDNA A-label matching, trailing
  dot/name normalization, and IP-literal origins requiring exact IP SANs;
  reject CN fallback, reverse-DNS matches, and identities derived from DNS
  answers or incoming request headers.
- Test locally configured private trust anchors and a valid intermediate
  chain; reject missing intermediates when path construction cannot complete,
  untrusted roots, invalid path constraints, and a revoked certificate when
  the configured revocation policy requires online/offline status.
- Exercise supported TLS 1.2 and TLS 1.3 policy, mandatory TLS 1.3 cipher
  suite negotiation, certificate selection, malformed handshakes, alerts,
  and downgrade/version negotiation. Confirm TLS 1.0/1.1 are rejected per
  current TLS policy and HTTP/2 ALPN is negotiated only with compliant
  settings.
- Verify 0-RTT is disabled for proxy requests, or prove any enabled request
  is replay-safe and cannot duplicate a state-changing upstream action.
- Test certificate rotation and cluster propagation while handshakes are
  active; ensure renewed certificates are used without serving a private
  key, stale identity, or mismatched FQDN to another route.

Review limit: the complete texts and registered errata of these three RFCs
were reviewed for TLS 1.3, service identity, and PKIX path validation. This
does not review the complete TLS policy dependency set (including RFC 9325,
SNI/ALPN RFCs, current CA/B requirements, ACME, OCSP, or the CRL/OCSP
operational profile), nor does it establish implementation conformance.

## TLS deployment guidance from RFC 9325

The full text of [RFC 9325](https://www.rfc-editor.org/rfc/rfc9325) and its
RFC Editor errata catalog (no matching errata) were reviewed. It obsoletes
RFC 7525 and updates RFCs 5288 and 6066. TLS implementations MUST NOT
negotiate SSL 2.0/3.0 or TLS 1.0/1.1, MUST support TLS 1.2, SHOULD support
TLS 1.3, and MUST prefer TLS 1.3 when supported. TLS 1.2 clients MUST NOT
fall back to older versions. When a protocol offers both implicit TLS and
STARTTLS, implementations MUST support implicit TLS and operators MUST
prefer it; STARTTLS-only protocols need a strict plaintext prohibition.
Disable TLS 1.2 compression. Protect and rotate resumption ticket keys and
limit ticket validity; TLS 1.3 resumption SHOULD use PSK-DHE. TLS 1.2 needs
secure renegotiation and extended-master-secret support. SNI and ALPN are
required TLS capabilities; unknown SNI should fail, and ALPN mismatches
should fail to prevent cross-protocol attacks. Multi-node service deployments
SHOULD keep equivalent TLS security configurations. 0-RTT MUST NOT be used
unless the application protocol explicitly defines safe use.

For TLS 1.2, RFC 9325 prohibits NULL, RC4, and suites below 112-bit strength;
it recommends at least 128-bit strength, forward secrecy, AEAD suites, and
discourages static RSA and static DH/ECDH. These are general BCP
recommendations, not the complete mail protocol profile. RFC 9325 explicitly
does not replace the TLS requirements of existing application protocols.
The implementation still needs a per-listener profile covering SMTP MX,
submission, IMAP, POP3, ManageSieve, and reverse-proxy TLS, including
certificate identity, DANE/MTA-STS interaction, and interoperability choices.

## Full-text SMTP and DSN review

The full texts of [RFC 5321](https://www.rfc-editor.org/rfc/rfc5321),
[RFC 3207](https://www.rfc-editor.org/rfc/rfc3207),
[RFC 2920](https://www.rfc-editor.org/rfc/rfc2920),
[RFC 6152](https://www.rfc-editor.org/rfc/rfc6152),
[RFC 3461](https://www.rfc-editor.org/rfc/rfc3461),
[RFC 3463](https://www.rfc-editor.org/rfc/rfc3463),
[RFC 3464](https://www.rfc-editor.org/rfc/rfc3464),
[RFC 6409](https://www.rfc-editor.org/rfc/rfc6409),
[RFC 4954](https://www.rfc-editor.org/rfc/rfc4954), [RFC 8314](https://www.rfc-editor.org/rfc/rfc8314), and
[RFC 8997](https://www.rfc-editor.org/rfc/rfc8997) were reviewed, including
their protocol, conformance, security, IANA, and reference sections. The RFC
Editor publication records and errata pages were checked. Verified errata
exist for RFCs 3461, 3464, 4954, 5321, and 6409; each erratum still needs an
implementation-specific applicability decision before the register is
closed. RFC 8314 is updated by [RFC 8997](https://www.rfc-editor.org/rfc/rfc8997).
RFC 8997 requires TLS 1.2 or later for email submission and access, deprecates
TLS 1.0 and 1.1 for those services, and updates RFC 8314's default client
confidentiality expectations. It has no IANA actions and the RFC Editor errata
search returned no matching errata. RFC 8996 is also full-text reviewed below.
These reviews record requirements, not implementation conformance.

### Full-text review: RFC 8996

[RFC 8996](https://www.rfc-editor.org/rfc/rfc8996) is BCP 195 and obsoletes
RFCs 5469 and 7507 while updating many TLS-using RFCs, including RFC 8314.
Sections 4 and 5 prohibit negotiating TLS 1.0 and TLS 1.1; a peer receiving
either version in the ClientHello version field must send a `protocol_version`
alert and close. A TLS server still accepts any `03xx` record-layer version in
ClientHello for compatibility without negotiating TLS 1.0 or 1.1. Section 6
strengthens RFC 7525's TLS 1.0/1.1 and DTLS 1.0 prohibitions to MUST NOT.
Section 7 documents the interoperability cost of dropping older peers; it
does not authorize fallback. Section 9 has no IANA actions. The complete
normative and informative references were inspected. The current RFC Editor
errata page lists verified editorial Errata 7103 and 7796 and
held-for-document-update editorial Erratum 7769; they concern link rendering
and typographical/capitalization details and do not change these protocol
requirements. The RFC status, relationships, sections, and errata were checked
on 2026-12-15. TLS policy decisions and implementation conformance remain open.

### Full-text review: RFC 7372

[RFC 7372](https://www.rfc-editor.org/rfc/rfc7372) is Standards Track and
updates RFC 7208. It registers enhanced status codes X.7.20–X.7.26 for DKIM,
SPF, reverse-DNS, and multiple-authentication failures. The basic SMTP reply
is 550 except for SPF evaluation errors, which may use 451 or 550 according
to temporary or permanent failure. When multiple authentication mechanisms
fail and rejection is warranted, Section 4 says the receiver SHOULD use the
multiple-failures code rather than expose only the first mechanism. The
receiver is not obligated to disclose authentication policy: Section 5
permits generic enhanced status codes to avoid revealing it. Section 4 also
warns that rejecting mail solely for missing DKIM signatures conflicts with
RFC 6376 advice; the status-code registry does not endorse that policy.
Section 6 registers the codes; the normative references were inspected. The
RFC Editor record confirms the RFC 7208 update, and its current errata search
returned no matching errata on 2026-12-15. Exact local rejection policy and
implementation conformance remain undecided.

### Full-text review: RFC 5248

[RFC 5248](https://www.rfc-editor.org/rfc/rfc5248) is BCP 138 and updates
RFCs 3463, 4468, and 4954. It defines the IANA SMTP Enhanced Status Codes
registry, its class, subject, and enumerated-code tables, required entry
fields, and the Specification Required review process. RFCs that define new
codes must register them to avoid conflicting meanings. Section 2.3 limits
ordinary registry updates to descriptions or references for non-standards
track entries; standards-track registrations change with their governing
specification, with IESG-directed corrections as an exception. Section 3
warns that enhanced codes can disclose implementation and security details.
The IANA registry was checked on 2026-12-15; it was last updated 2024-12-06
and includes RFC 7372's X.7.20–X.7.26 entries. The RFC Editor errata page
lists technical Erratum 8207 as **Reported**: it says RFC 5248's X.5.3
associated basic reply should be 452, citing RFC 5321's recipient-limit
rule, rather than the registered 451. The erratum is not verified; the
applicability to the intended `Too many recipients` case remains unresolved.
The normative and informative references were inspected.

### Current SMTP product profile

The product contract separates unauthenticated public server-to-server
delivery from authenticated user submission. Port 25 accepts mail only for
hosted recipients and must never be an open relay. Ports 465 and 587 are
submission services requiring account authentication and TLS. SMTP from Tor
or I2P requires normal account authentication. Agents have `satellite` and
`backup` modes; the server/cluster owns validation, scanning, application
headers, signing, delivery, and DSNs. An Agent stores message and envelope
durably before returning `250`, retains accepted mail through retryable
failures, and releases it only after durable server acceptance or server-owned
permanent-failure/DSN handoff. RFC 5321 Section 4.4 defines the MTA-generated
`ID` clause in `Received`, which can carry the Agent's stable queue identifier
without adding a private SMTP command or message header. A server may use that
identifier for retry deduplication only when the immediate SMTP peer is
verified as an Agent; untrusted message-supplied trace fields are not an
identity source. RFC 3461 Section 4.4 defines `ENVID` for correlating a DSN
with the sender's transaction and explicitly assigns it no meaning to the
mail system, so it must not be repurposed as an idempotency key. RFC 5321
Section 4.5.4.1 also requires receiver SMTP to minimize delay before the final
DATA reply to reduce duplicates after timeouts. The product requires an
explicit Agent identity mechanism for trusted-IP mode because the current
contract requires deduplication by Agent identity and queue ID. IDEA.md now
defines this mechanism: the identity is exactly the enrolled `agents.id` UUID and
the Agent queue ID is carried with it in the Agent-generated `Received` `ID`
Atom. The server accepts this pair for Agent handoff only after resolving an
authorized direct peer to exactly one enrolled Agent, or authenticating that
Agent over TLS when IP resolution is absent or ambiguous. It also verifies
that the peer is currently authorized for the recipient's verified mail
domain. Ordinary trusted-IP MX delivery does not assert Agent identity. An
untrusted message `Received` field and RFC 3461 `ENVID` never establish Agent
identity or deduplication. The UUID plus queue ID is the idempotency key, and
the original SMTP peer IP, HELO, and envelope must remain authenticated
metadata for server-side SPF and policy checks. This resolves the product
identity decision; SMTP implementation and interoperability evidence remain
open. The exact EHLO extension set and per-listener TLS behavior also remain
undecided.

### Full-text review: RFC 6530 EAI framework

[RFC 6530](https://www.rfc-editor.org/rfc/rfc6530) is Standards Track,
obsoletes RFCs 4952, 5504, and 5825, and has no matching RFC Editor errata. Its
complete framework, terminology, downgrade analysis, Unicode normalization and
security guidance, and references were reviewed with the current RFC Editor
record on 2026-12-15. It describes SMTPUTF8 as an end-to-end capability across
SMTP transport, UTF-8 headers, and internationalized DSNs; it is a framework,
not a wire protocol replacing the normative details in RFCs 6531–6533. It
explicitly rejects in-transit transformations of local-parts because only the
final delivery MTA may assign them semantics.

Implementation consequences:

- Relay nodes must either negotiate SMTPUTF8 explicitly or reject/defer and
  return responsibility through a standards-compliant DSN. A message accepted
  by an SMTPUTF8-capable node cannot be silently rewritten for a non-capable
  next hop. Keep the SMTPUTF8 capability consistent across all MX nodes and
  internal cluster/Agent handoffs.
- Do not downgrade local-parts in transit or invent ASCII aliases. Only an
  originating submission service or final delivery system may transform data
  under a documented, information-preserving policy with an authoritative
  mapping. Never assume an ASCII and internationalized address are bound to
  the same identity without verified ownership. Preserve original forms if a
  store or access client needs a compatibility view.
- Apply UTF-8 consistently to addresses, headers, queue records, message stores,
  filters, logs, reporting, admin tools, and access protocols. An MTA that
  accepts SMTPUTF8 while its IMAP/POP/Sieve or storage path corrupts UTF-8 is not
  an end-to-end internationalized system. Review the current replacement EAI
  extensions for POP/IMAP before claiming those protocols are compatible.
- Treat normalization as a mailbox provisioning and identity policy. Support
  NFC forms, consider documented aliases for equivalent user input, and do not
  rewrite an existing local-part at arbitrary relay boundaries. Never use
  NFKC globally where it could merge distinct names. Prohibit control characters
  and backspace; handle punctuation and spaces according to protocol grammar.
- Protect operators and users from Unicode confusables in identities and
  interfaces. Preserve exact address bytes for signatures, forensic records,
  and policy decisions; make potentially deceptive forms visibly distinguishable.
  Do not infer identity from visual similarity, normalized lowercase, or
  unverified downgrade metadata.
- Treat signature verification as sensitive to canonicalization. Never upgrade
  or downgrade signed/encrypted message headers without checking whether the
  transformation invalidates the signature or loses information. Filters must
  parse the same UTF-8 grammar and reject malformed input consistently with the
  user agent to avoid parser differentials.

Tests must cover a mixed-capability MX set, SMTPUTF8 relay rejection and DSN
paths, no in-transit local-part rewriting, message preservation across storage
and access protocols, malformed UTF-8 consistency across filters/UI, Unicode
normalization and alias policy, confusable display, signature preservation,
and Agent/cluster capability mismatch. RFC 6530's framework is not evidence of
conformance; all protocol-specific companion RFCs and current access-protocol
updates must be implemented and tested.

### Full-text review: RFC 6533 internationalized DSN and MDN

[RFC 6533](https://www.rfc-editor.org/rfc/rfc6533) is Standards Track,
obsoletes RFC 5337, and updates RFCs 3461, 3464, 3798, and 6522. The complete
text, ABNF, IANA registrations, security section, and normative references were
reviewed with the current RFC Editor record and errata page on 2026-12-15; no
matching errata are listed. It defines the UTF-8 address type for DSN/MDN data,
three representations for preserving recipients across 7-bit and SMTPUTF8
paths, and `message/global-delivery-status`, `message/global-headers`, and
`message/global-disposition-notification`. The selected SMTPUTF8 profile must
apply these rules with RFCs 3461, 3464, 3798, 6522, 6531, and 6532.

Implementation consequences:

- When an SMTP server advertises both DSN and SMTPUTF8, it MUST accept the
  UTF-8 address type in ORCPT. Use `utf-8-addr-xtext` where 7-bit safety is
  required or SMTPUTF8 is unavailable; `utf-8-address` is allowed only for
  SMTPUTF8-capable paths with no forbidden ORCPT characters. Apply `unitext`
  escaping to the specified ASCII controls/space/backslash/plus/equal and
  non-ASCII code points. Preserve the original recipient across aliases,
  forwarding, queue retry, and DSN generation.
- Generate and parse the internationalized DSN/MDN media types with the
  required UTF-8 field syntax and `multipart/report` compatibility. Receivers
  must handle mixed legacy and internationalized report parts.
  `message/global-delivery-status` and `message/global-disposition-notification`
  use 8bit transfer encoding unless the path is 7-bit-only, in which case use
  quoted-printable or base64. Preserve message/global headers/content without
  lossy conversion; `message/global-headers` has no charset parameter.
- Include localized diagnostics with distinct language tags when provided. Keep
  machine-readable status fields valid and distinguish them from diagnostic
  prose. Do not place unrestricted UTF-8 into legacy message/delivery-status
  fields or 7-bit transport.
- Correlate reports with accepted messages and recipients using stable queue
  IDs and message identifiers. A DSN does not prove delivery unless its source
  is trusted. Never take automated account, list, or directory action based on
  an unauthenticated report; apply abuse controls against forged return paths
  and backscatter, enforce null reverse paths for DSNs, and rate-limit report
  generation.
- Bound parser input, recipient count, localized diagnostics, nesting, and
  returned message size. Validate and safely render UTF-8 diagnostics and
  addresses in logs and admin pages; do not let malformed reports exhaust
  memory or hide spoofed identifiers.

Tests must cover ORCPT parameter encoding across SMTPUTF8/non-SMTPUTF8 and 7-bit
paths, all three address forms, original-recipient preservation through
rewrites, each new DSN/MDN media type, multipart/report combinations with old and
new types, 8bit versus 7bit transfer encoding, localized diagnostics, duplicate
language tags, malformed report fields, report correlation, null reverse paths,
backscatter limits, and UTF-8-safe operator display. The SMTP server may
advertise SMTPUTF8 and DSN together only after RFCs 3461/3464/3798/6522 and
6531/6532/6533 behaviors are integrated and tested end to end.

### Full-text review: RFC 6531 SMTPUTF8

[RFC 6531](https://www.rfc-editor.org/rfc/rfc6531) is Standards Track and
obsoletes RFC 5336. The complete text, ABNF, security discussion, IANA registry
changes, and references were reviewed with the RFC Editor record and errata on
2026-12-15. Errata lists verified technical Erratum 7580, which clarifies that
RFC 6531 extends rather than replaces the RFC 5321 mailbox/domain grammar, and
held technical Erratum 4996 about the non-ASCII range described for `atext`.
The held clarification is not silently treated as adopted. RFC 6531 depends on
RFCs 5321, 5322, 5890, 6152, 6530, 6532, and 6533; the SMTPUTF8 framework,
header syntax, and internationalized DSN RFCs remain to be reviewed in full.

Implementation consequences:

- An SMTP server advertising `SMTPUTF8` must fully implement RFC 6531 and must
  also advertise `8BITMIME`. A client sending an internationalized envelope
  address or RFC 6532 header must include the valueless `SMTPUTF8` MAIL
  parameter, and must send `BODY=8BITMIME`; SMTPUTF8 itself does not imply a
  non-ASCII body. The EHLO keyword has no parameters. Add the RFC's 10-octet
  increase to the MAIL command line limit.
- Do not send internationalized addresses or headers to a next hop that does
  not advertise SMTPUTF8. A submission service may transform a message only
  under an explicit, loss-aware MSA policy; a relay must reject or defer, try
  another MX, or generate a compliant DSN after acceptance. Never silently
  strip, transliterate, or downgrade internationalized addresses or headers.
- Parse UTF-8 mailbox syntax with RFC 5321's delimiters and the RFC 6531 grammar.
  Validate domain names with IDNA and perform DNS resolution using a Unicode-aware
  resolver or the corresponding A-label form. Keep Unicode local-parts intact;
  address normalization and equality need an explicit profile from RFC 6530 and
  must not be guessed.
- In SMTPUTF8-related `Received`/trace fields, use the prescribed A-label/U-label
  forms and maintain ASCII-only EHLO names before extension negotiation. Keep
  replies ASCII except the limited UTF-8 cases permitted by RFC 6531; implement
  251/551 and VRFY/EXPN negotiation rules and status codes X.6.7–X.6.9. Do not
  use deprecated X.6.10.
- If the server advertises DSN and SMTPUTF8, it must implement RFC 6533. Ensure
  logs, admin reports, abuse tooling, and search/display paths preserve UTF-8 or
  provide a safe, auditable ASCII representation; protect against visually
  confusable identifiers and terminal-control display.
- Advise that every MX for a domain support SMTPUTF8 or none do; mixed capability
  can cause intermittent delivery failures. Do not advertise SMTPUTF8 until all
  active nodes in the cluster and the Agent-to-server path can preserve it.

Tests must cover EHLO advertisement, mandatory 8BITMIME pairing, valueless MAIL
parameter rules, MAIL line length, non-ASCII local-part parsing, U-label/A-label
DNS lookup, no-extension rejection/defer/alternate-MX behavior, no destructive
downgrade, reply-code limitations and negotiated UTF-8 replies, trace fields,
DSN requirements, and cluster/Agent capability consistency. No SMTPUTF8
conformance claim is valid until RFCs 6530, 6532, and 6533 and their current
updates/errata are reviewed and end-to-end behavior is tested.

### Normative requirements and decisions

- **SMTP state and acceptance (RFC 5321):** implement the receiver command
  state machine, CRLF framing, dot transparency, reply ordering and limits.
  Preserve envelope state separately from message bytes. Accept at least 100
  recipients per transaction and messages of at least 64 KiB. A `250` after
  DATA transfers responsibility; accepted messages must not be lost or
  returned to the client as if they were not accepted. Use a null reverse path
  for DSNs. Retry intervals should generally be at least 30 minutes, with
  retry lifetime generally 4–5 days or longer. The product's stronger
  durable-spool and cluster-acknowledgment contract still requires
  implementation and crash/failover evidence.
- **Trace and relay (RFC 5321):** prepend the Agent's required `Received` line
  without deleting or rewriting existing trace fields. A relay must otherwise
  preserve message content. The Agent's product restriction to adding only
  this trace line is stricter than a general server's permitted processing.
- **STARTTLS (RFC 3207):** advertise STARTTLS only when available. After the
  TLS handshake, discard session state learned before TLS and require a new
  EHLO. Do not pipeline commands across the TLS transition. RFC 7817 updates
  email certificate identity behavior; RFC 3207 alone is not a current
  identity-validation profile.
- **PIPELINING (RFC 2920):** advertise only when implemented. Keep replies in
  command order, preserve synchronization after negative replies, and treat
  DATA as a synchronization boundary.
- **8BITMIME (RFC 6152):** advertise only when transfer semantics are
  supported. Accept `BODY=8BITMIME` only after negotiation and preserve the
  declared body capability through relay or apply a documented conversion
  policy. 8BITMIME does not provide SMTPUTF8 support.
- **DSN negotiation and format (RFCs 3461, 3463, 3464):** parse and validate
  `RET`, `ENVID`, `NOTIFY`, and `ORCPT`; preserve applicable recipient
  parameters through aliases and relays; use enhanced status codes
  consistently; and format generated notifications as `multipart/report`
  with `message/delivery-status`. Generated DSNs use a null reverse path to
  prevent loops. Multi-recipient partial acceptance and the Agent's durable
  DSN handoff need explicit mapping to DSN semantics.
- **Submission and AUTH (RFCs 6409 and 4954):** keep the MSA submission service
  separate from public MTA reception. Require authentication on submission
  unless a separately specified authorization mechanism applies. Advertise
  supported mechanisms accurately; enforce command sequencing; prohibit AUTH
  during an active transaction and repeated successful AUTH in one session.
  PLAIN requires TLS. AUTH parameters must not be treated as proof of local
  authentication without their specified safeguards.
- **Email TLS profile (RFCs 8314 and 8997):** support implicit TLS on
  submission port 465 and STARTTLS on 587 as distinct listener profiles.
  Require TLS 1.2 or later for submission and access, reject TLS 1.0/1.1, and
  require certificate validation for the default client confidentiality
  expectation. Do not downgrade to plaintext after TLS failure. Port 25's
  opportunistic STARTTLS and cleartext server-to-server behavior need a
  separate explicit profile.

### Open dependencies and interoperability cases

RFC 5321's dependency list is recorded earlier in this document, but the
complete current SMTP profile still depends on additional work:

- Review RFC 7817, RFC 9325, RFC 8446, RFC 9525, RFCs 4422 and 4616,
  and their current updates/errata for TLS, service identity, and SASL.
- Review RFC 5248 and the live IANA SMTP extension and enhanced-status-code
  registries; RFC 5321 relies on registered extensions, so the selected RFC
  list alone does not define the complete advertised surface.
- Review RFC 5322 and MIME RFCs 2045, 2046, and 2049 for DSN message syntax;
  review RFCs 6531–6533 before enabling SMTPUTF8 or internationalized DSNs.
- RFC 1870 is now full-text reviewed and the Agent's bounded `SIZE` behavior
  has regression coverage. Review RFC 3848 for SMTP trace clauses. DNS/MX
  routing, DANE, MTA-STS, and certificate lifecycle are separate conformance
  areas already tracked in this register.

Before claiming conformance, tests must cover SMTP state transitions and
limits; CRLF/dot handling; spool-full and crash behavior before and after
`250`; stable-ID retries; temporary versus permanent failures; STARTTLS state
reset and no plaintext fallback; implicit-TLS 465 and STARTTLS 587; AUTH
sequencing and PLAIN-over-TLS; PIPELINING response order; negotiated 8BITMIME;
DSN parameter validation, ORCPT/ENVID propagation, null reverse path, MIME
format and loop prevention; hosted-recipient delivery on port 25 without
open relay; and Agent mode, verification, and cluster-fencing behavior.

The applicable verified errata, normative dependencies and registries, exact
listener extension sets, SMTPUTF8 decision, message/recipient/time limits,
and conformance evidence remain open. No RFC-compliance claim is made.

## Full-text internationalized header review

The full text of [RFC 6532](https://www.rfc-editor.org/rfc/rfc6532), including
its syntax changes, message/global registration, security and IANA sections,
references, and current errata, was reviewed with the RFC Editor record on
2026-12-15. RFC 6532 obsoletes RFC 5335 and updates RFC 2045. Verified editorial
Erratum 3153 corrects a reference to RFC 6530 Section 13. Reported technical
Erratum 6036 proposes extending the RFC 2045 `token` grammar to UTF-8; this
remains unverified and conflicts with the present ASCII parameter grammar, so
retain ASCII parameter names/values per the current published profile until
standards action resolves the issue. The specification requires SMTPUTF8 for
SMTP transmission and relies on RFCs 6530 and 6531 for the broader EAI model.

Implementation consequences:

- Permit valid UTF-8 in RFC 5322 field values only when the SMTPUTF8 format is
  negotiated and supported end to end. Field names remain ASCII. NFC SHOULD be
  used; NFKC SHOULD NOT be used because it can lose distinctions needed to
  spell names. Do not normalize local-parts in ways not authorized by the
  selected EAI profile.
- Enforce the RFC 5322 hard limit as 998 octets per line excluding CRLF. The
  78-character recommendation is for display width and remains character-based.
  Bound total header octets, field count, and UTF-8 parsing work independently.
- Use direct UTF-8 instead of RFC 2047 encoded words when generating headers in
  an SMTPUTF8 message. Existing encoded words may be decoded when converting
  messages, but validate the resulting structured field and do not generate an
  invalid address or other syntactically broken header.
- Treat `message/global` as an encapsulated internationalized message. Preserve
  recursive structure and permit transfer encoding as specified by the type.
  Use a suitable encoding when the destination is 7-bit-only; unknown systems
  may handle this media type as an opaque attachment. Never claim lossless
  down-conversion when recipients cannot process internationalized headers.
- Apply Unicode security measures to addresses, display names, logs, search,
  moderation, DKIM/S/MIME verification, admin tools, and audit records. Prevent
  buffer truncation and compare complete address lengths. Make confusable or
  ambiguous identifiers discernible to administrators without altering stored
  message bytes.

Tests must cover valid and invalid UTF-8 at each grammar position, ASCII-only
field names and MIME parameters, NFC/NFKC policy, 998-octet and 78-character
limits, encoded-word conversion safety, message/global recursive handling,
7-bit transfer encoding, long addresses, signature verification, and safe log
display. SMTPUTF8 conformance requires the RFC 6531 negotiation and downgrade
tests above plus full review of RFC 6530 and 6533.

## Full-text EAI access-protocol review

### Unicode text format and terminology dependencies

The complete texts of [RFC 5198](https://www.rfc-editor.org/rfc/rfc5198)
(Net-Unicode) and [RFC 6365](https://www.rfc-editor.org/rfc/rfc6365)
(internationalization terminology) were reviewed with the current RFC Editor
records and errata on 2026-12-15. RFC 5198 is Standards Track, obsoletes RFC
698, updates RFC 854, and has verified editorial Erratum 1401, reported
technical Erratum 7337, held editorial Erratum 1400, and rejected editorial
Erratum 1402. Erratum 7337 questions whether U+0080–U+009F are incorrectly
included in a statement describing ASCII controls; it remains reported and
is not adopted. RFC 6365 is BCP 166, obsoletes RFC 3536, and has verified
editorial Erratum 3058 and rejected editorial Erratum 4005. RFC 6365 is a
terminology reference and does not establish a wire format or product
internationalization profile.

RFC 5198 defines UTF-8 text streams with CRLF line endings when the protocol
has lines, recommends NFC before transmission, prohibits C1 controls and a
leading BOM, and prohibits transmitting code points unassigned in the
implementation's Unicode version. Receivers should tolerate unnormalized
input without excessive reaction. It explicitly is not intended for
protocols that already allow UTF-8 and precisely define its use. Therefore,
SMTPUTF8, IMAP UTF-8, POP3 UTF8, MIME, message headers, Sieve strings, and
credentials must follow their own specifications; do not apply RFC 5198
normalization, control, BOM, or line rules indiscriminately to message bytes,
mailbox identifiers, passwords, or MIME bodies. In particular, do not
normalize stored or signed message content, SMTP local-parts, or credentials
unless the applicable profile explicitly requires it. RFC 6365 terminology
helps distinguish character repertoires, code points, encodings, text, and
protocol elements; protocol keywords and syntax remain ASCII where their
specifications require it.

The complete text of [RFC 3629](https://www.rfc-editor.org/rfc/rfc3629)
(STD 63, UTF-8) was reviewed with the current RFC Editor record and errata on
2026-12-15. It obsoletes RFC 2279 and has no matching errata. Its normative
references are Unicode and ISO/IEC 10646; RFC 2119 is already recorded as
reviewed in the grammar register. UTF-8 encodes Unicode scalar values through
U+10FFFF in one to four octets and excludes UTF-16 surrogate code points.
Decoders must reject overlong forms, surrogate encodings, continuation or
leading octets outside the valid ranges, and values above U+10FFFF; do not
accept CESU-8 or obsolete five- and six-octet forms. Apply syntax validation
before security-sensitive parsing and use the same validity policy across
mail, credentials, access protocols, filters, logs, and web rendering to
prevent parser differentials. RFC 3629 cautions against stripping a leading
BOM without a layer-specific reason because that changes character counts or
signatures; RFC 5198 independently forbids a BOM at the beginning of its
Net-Unicode text strings. The correct behavior is determined by each mail
protocol and content format, not by a global byte-stripping rule. Unicode
version policy and protocol-specific treatment remain open. Do not claim a
generic Net-Unicode or UTF-8 mail-protocol conformance level for the platform.

The full texts of [RFC 6856](https://www.rfc-editor.org/rfc/rfc6856) (POP3
UTF-8), [RFC 9755](https://www.rfc-editor.org/rfc/rfc9755) (IMAP UTF-8),
[RFC 6857](https://www.rfc-editor.org/rfc/rfc6857) (high-fidelity post-delivery
downgrading), [RFC 6858](https://www.rfc-editor.org/rfc/rfc6858) (simplified
POP/IMAP surrogates), [RFC 8264](https://www.rfc-editor.org/rfc/rfc8264)
(PRECIS framework), and [RFC 8265](https://www.rfc-editor.org/rfc/rfc8265)
(PRECIS usernames and passwords) were reviewed with current RFC Editor records
and errata on 2026-12-15. RFC 8264 obsoletes RFC 7564 and has reported
technical Erratum 5478, which questions the undefined `Control(cp)` term in its
category definition; the report is unresolved. RFC 6856 obsoletes RFC 5721 and
has no matching errata. RFC 9755 obsoletes RFC 6855; verified technical
Erratum 8697 corrects Section 6's `message/rfc` to `message/rfc822`. RFC 6855
itself has verified
technical Erratum 4029, which extends charset conflict handling beyond SEARCH,
including MULTISEARCH, SORT, and THREAD; RFC 9755 incorporates that guidance.
RFC 6857 has verified technical Erratum 3955 (Q-encoding must escape `@` and
`.` in encoded-words), reported technical Erratum 6573 (adjacent encoded-words
can remove the intended space between display name and address), and held
technical Errata 5419 (Return-Path grammar) and 6930 (mailbox downgrading
grammar and conflict with RFC 2047). RFC 6858 updates RFC 3501 and has no
matching errata. RFC 8265 obsoletes RFC 7613 and defines UsernameCaseMapped,
UsernameCasePreserved, and OpaqueString PRECIS profiles. Its errata page lists
reported technical Erratum 5479, which questions whether context-specific
IdentifierClass validation applies to each username userpart or to the
assembled username; the report remains unresolved and is not adopted.

Implementation consequences:

- PRECIS requires an application to identify the protocol slots and entities
  responsible for preparation, enforcement, and comparison. Apply the selected
  profile's operations in order (width mapping, additional mapping, case
  mapping, normalization, directionality, then class validity/context checks),
  stabilize the result, and reject invalid or context-unverified code points.
  Do not add custom profiles without need; maintain one consistent policy across
  enrollment, login, storage, mail protocols, aliases, and authorization. Use
  NFC where the profile calls for it, preserve password case and entropy, and
  do not map confusables into equivalent identities. Erratum 5478 leaves the
  definition of `Control(cp)` unresolved; do not treat its proposed correction
  as adopted. IANA's current PRECIS Derived Property Value registry redirects
  to its Unicode 6.3.0 table; the profile registry lists UsernameCaseMapped,
  UsernameCasePreserved, OpaqueString, and Nickname. Pin and document the table
  and Unicode behavior used by the implementation instead of inheriting host
  library defaults; the supported version policy remains open.
- POP3 must advertise and implement only the `UTF8` and `LANG` capability
  behavior it actually supports. `UTF8` enables UTF-8 message transfer;
  messages requiring UTF-8 must not be sent unmodified before the mode is
  enabled. Reject retrieval or use an explicitly selected standardized
  surrogate algorithm; a surrogate is not the original message. The `USER`
  capability argument controls whether UTF-8 is accepted in USER/PASS/APOP.
  Do not issue or accept STLS after successful UTF8 negotiation.
- IMAP4rev1 UTF-8 support uses `UTF8=ACCEPT` or `UTF8=ONLY`, with the client
  enabling `UTF8=ACCEPT` before the server sends UTF-8 quoted strings. Reject
  malformed UTF-8, apply the defined mailbox-name restrictions, avoid
  conflicting SEARCH/SORT/THREAD charsets, and enforce APPEND's UTF-8 header
  rules. RFC 9755 removes RFC 6855's APPEND `UTF8` data item; do not implement
  that obsolete item. IMAP4rev2 follows RFC 9051's integrated behavior and
  does not need RFC 9755's extension.
- RFC 6857 and RFC 6858 create different surrogate message forms. RFC 6857
  preserves more original header information through encoded-words and
  `Downgraded-*` fields, but its mailbox downgrade algorithm has held errata
  about its grammar and RFC 2047 compatibility; apply verified Erratum 3955
  and do not adopt reported or held corrections without interoperability
  analysis. RFC 6858 is intentionally lossy: it substitutes invalid `.invalid`
  addresses, removes unsupported MIME parameters and fields, and can alter
  message size. Its IMAP response behavior is specified as an update to RFC
  3501, so check applicability against RFC 9051 before using it with IMAP4rev2.
  Both approaches can invalidate signatures, confuse caches, or cause
  permanent loss if a client deletes its only downloaded copy. Preserve
  original bytes and identity; never present a surrogate as an equivalent
  signed original. Any downgrade behavior needs an explicit policy and
  independent conformance tests.
- RFC 6856 allows SASLprep or a Standards Track successor for UTF-8 POP3
  credentials. RFC 8265 warns that application protocols must explicitly
  define adoption and enforcement points; do not change an existing credential
  profile non-coordinately. Its reported Erratum 5479 leaves open the scope of
  contextual username validation, so define the application profile without
  treating the proposed clarification as adopted. Select username/password
  profiles, identity normalization, and migration behavior before enabling
  internationalized credentials. Prevent credential probing and Unicode
  parsing/comparison inconsistencies.

The normative dependency closure, current IMAP extension compatibility, exact
credential profile, downgrade policy, selected POP3/IMAP capability sets, and
protocol conformance tests remain open. No EAI access-protocol compliance
claim is made.

## Full-text Internet Message Format review

The full text of [RFC 5322](https://www.rfc-editor.org/rfc/rfc5322), including
its syntax, obsolete syntax, security and IANA sections, examples, differences
from earlier specifications, and references, was reviewed with the RFC
Editor's current record and errata page on 2026-12-15. RFC 5322 is Standards
Track, obsoletes RFC 2822, updates RFC 4021, and is updated by RFC 6854. It
defines message contents, not the SMTP envelope, transport encoding, or local
storage format. MIME and SMTPUTF8 therefore remain separate required reviews.

RFC 5322's current errata page lists eight verified reports, ten held for
document update, and thirteen rejected reports; it lists no reported items.
Verified technical Errata 1905 and 1908 correct obsolete `obs-unstruct` and
`obs-FWS` grammar, 3979 permits CFWS with an otherwise empty `Received` token
list, and 6639 permits the whitespace found before obsolete time-zone tokens.
These concern syntax a conformant receiver must accept, though obsolete forms
must never be generated. Verified editorial Errata 1766, 2515, 2579, and 6920
clarify dot-atom wording, correct two examples involving comments around `@`,
and prefer the name ASCII; they do not establish a new message-processing
profile. The remaining held reports are technical 1906, 2950, 3135, 4692,
5867, 5905, 5918, and 6921 and editorial 2726 and 3048. They are recorded but
not silently applied; their parser and interoperability impact remains to be
assessed. Rejected reports are not implementation guidance.

Implementation consequences for the current product scope:

- Keep the SMTP envelope and message headers separate. `To`, `Cc`, and `Bcc`
  are message content and cannot replace the SMTP recipient envelope. Ensure
  Bcc recipients are never disclosed to other recipients in delivered copies.
- Generate only current RFC 5322 syntax. Require one `Date` and one `From`;
  when `From` has multiple mailboxes, include `Sender`. Generate globally
  unique `Message-ID` values. Validate date-time semantics, not only syntax.
- Parse the obsolete grammar for reception without generating obsolete forms.
  Evaluate the standard library parser against the verified grammar errata,
  including old date zones, folded fields, nested comments, empty `Received`
  token lists, and obsolete address syntax. Unknown or malformed input must
  not crash the server or cause accepted data to be irretrievably lost.
- Do not assume header order. Preserve field order when relaying or
  transforming; keep trace and resent fields in prepended blocks. The server
  adds its own trace field without rewriting prior trace fields.
- Enforce CRLF framing and the 998-character hard line limit for generated
  lines; prefer the 78-character recommendation where folding permits. Bound
  parser resources while handling longer received lines robustly. Reject
  header injection in generated values and sanitize dangerous terminal
  controls at display boundaries without stripping useful message data
  indiscriminately.
- RFC 5322 covers ASCII Internet Message Format and does not define MIME
  bodies. Do not claim attachment, multipart, non-ASCII header, or SMTPUTF8
  conformance until the applicable MIME and internationalization RFCs are
  reviewed and tested.

Conformance cases must distinguish receiving from generation: parse current
and obsolete forms, reject obsolete generation, preserve envelope/header
separation and Bcc privacy, exercise duplicate standard-field handling,
Message-ID uniqueness, date validity, CRLF and fold boundaries, line lengths,
trace-field order, and malformed-input recovery. Verify raw body preservation
where no transformation is required, since line or header normalization can
affect signatures and downstream parsing. RFC 6854 and the MIME RFC family are
still dependencies; implementation conformance is not established.

### Full-text review: RFC 6854 update

[RFC 6854](https://www.rfc-editor.org/rfc/rfc6854) is Standards Track and
updates RFC 5322. Its full text, IANA changes, examples, security discussion,
references, and current RFC Editor errata page were reviewed on 2026-12-15;
the errata page has no matching reports. The RFC changes `From` from
`mailbox-list` to `mailbox-list / address-list`, and `Sender` from `mailbox`
to `mailbox / address`. It makes the corresponding changes to `Resent-From`
and `Resent-Sender`. If `From` contains more than one mailbox across groups,
`Sender` is required; a group in `Sender` must not contain more than one
mailbox.

Mailbox-only syntax remains the normal form: RFC 6854 says `From` and `Sender`
SHOULD NOT use groups, and user agents SHOULD NOT permit groups in outgoing
messages. Group syntax is limited-use because empty or grouped originators can
break replies, sorting, filtering, identity checks, and deliverability. The
receiver must still parse it, including empty groups; it must not invent a
mailbox address when no usable originator exists. A generated message uses a
mailbox form by default. Any exceptional group generation needs an explicit
product policy and interoperability evidence.

Conformance cases should parse `From` and `Resent-From` with empty and
non-empty groups, count contained mailboxes when enforcing `Sender`, accept
the permitted single-mailbox `Sender` group, and retain mailbox-only output
as the default generator behavior. RFC 6854 defines a header-field registry
update but no new protocol parameter registry. RFCs 2026, 2119, and 5234 are
its additional normative references; message parsing and implementation
conformance remain open.

## Full-text MIME parameter extension review

The full text of [RFC 2231](https://www.rfc-editor.org/rfc/rfc2231), including
its parameter continuation grammar, charset/language encoding, RFC 2047
extension, IMAP guidance, ABNF changes, references, and current errata page,
was reviewed with the RFC Editor's current record on 2026-12-15. RFC 2231 is
Standards Track, updates RFCs 2045, 2047, and 2183, and obsoletes RFC 2184.
It defines extended MIME parameter values, continuation segments, language
labels, and parameter encoding. The errata page lists five verified reports
(476, 477, 478, 590, 7326), one held technical report (3269), and one reported
technical report (5701). Verified 477 corrects the extended-initial-value
production, 478 restores `encoding` to RFC 2047's encoded-word grammar, 590
adds required semicolons to a continuation example, and 7326 removes a stray
closing parenthesis in the ABNF. Held Erratum 3269 states the compatibility
constraint that parameter extension must not alter critical values such as a
multipart `boundary` or text `charset`. Reported Erratum 5701 questions the
regular-parameter-name grammar allowing a section suffix; implement the published
grammar while preserving that ambiguity for interop analysis.

Implementation consequences:

- Parameter attribute matching is case-insensitive; segment ordering is not
  significant. Sort continuation segments numerically, require the initial
  segment and a contiguous sequence from zero with no leading zeros or gaps,
  and concatenate values in order. Bound segment count and total decoded bytes
  to prevent resource exhaustion. Reject or safely preserve duplicate/conflicting
  names rather than selecting an attacker-controlled arbitrary variant.
- Extended values use `attribute*=` or numbered `attribute*0*=` forms. Parse
  charset and language at the first encoded segment only; the two apostrophe
  delimiters remain present when either field is empty. Percent escapes represent
  octets and must be valid hex. Decode bytes with the declared supported
  charset; never guess a charset or treat percent escapes as URL decoding.
- A continued value may mix encoded and unencoded segments, but if charset and
  language are present the first segment must be encoded. One parameter value
  cannot switch charset/language between segments. Extended encoded words carry
  optional language after charset and must still include the B/Q encoding token
  per verified Erratum 478.
- Keep the standard `boundary` and `charset` parameters intact as ordinary
  parameters; do not emit or accept continuations that transform these critical
  parser values. This follows the existing compatibility MUST clarified by held
  Erratum 3269 and prevents differential parsing across MIME implementations.
- Extended filenames are still untrusted suggestions. Prefer interoperable
  ASCII fallback plus extended form where product behavior requires it, while
  avoiding conflicting duplicate filename values. Apply the filename safety
  rules in the Content-Disposition section after decoding.

Tests must cover arbitrary parameter order, case-insensitive names, leading
zeros, gaps, duplicates, mixed encoded/plain segments, empty charset/language,
malformed percent escapes, unsupported charsets, encoded-word language syntax,
RFC 2047 B/Q recognition, size limits, and protection of boundary/charset
parameters. MIME parameter conformance remains incomplete until applicable
IANA charset/language registries and the selected SMTPUTF8/RFC 6532 behavior are
reviewed and tested.

## Full-text Content-Disposition review

The full text of [RFC 2183](https://www.rfc-editor.org/rfc/rfc2183), including
its syntax, parameters, presentation semantics, examples, registration rules,
security section, and current RFC Editor record/errata, was reviewed on
2026-12-15. RFC 2183 is Standards Track, updates RFC 1806, and is updated by
RFCs 2184 and 2231. RFC 2184 is an interim parameter-encoding specification
and RFC 2231 provides the current extended parameter mechanism; reconcile both
before emitting or interpreting non-ASCII or long filenames. Errata include
verified 485 (editorial spelling), 1457 (updated author boilerplate), and 3847
(incorrect semicolon in an example), plus reported technical Erratum 5330, which
questions the token versus quoted-string guidance. The reported correction is
not normative until resolved.

Implementation consequences:

- `Content-Disposition` is optional; absent means local presentation policy.
  `inline` may be displayed as part of the message; `attachment` requires an
  affirmative user action. Treat an unknown disposition as an attachment and
  ignore unknown parameters. Apply multipart disposition to the multipart as
  a whole, then honor part dispositions after the user opens it.
- `filename` is a suggestion only. Strip directory components and path
  traversal, normalize safely, enforce platform-specific name/length rules,
  avoid collisions and overwrite, reject dangerous device/reserved names, and
  save to a controlled download location. Never auto-execute, pipe, or save
  into startup/command search paths. Confirm before creating a local file.
- Parse parameter values according to the current MIME parameter grammar and
  RFC 2231 continuations/charset/language rules. Do not use RFC 2047 encoded
  words in MIME parameters. Preserve a safe fallback when extended parameters
  are malformed; do not concatenate attacker-controlled fragments ambiguously.
- Treat creation/modification/read dates and declared size as untrusted metadata.
  Do not use a declaration to allocate unbounded resources or set privileged
  filesystem timestamps; reject invalid dates and impose independent actual-size
  limits. POSIX `ctime` is not file creation time.
- Header disposition is a presentation hint, not a security verdict. Scan and
  validate bytes independently, render only safe formats, and require explicit
  action for active or unknown content.

Tests must cover inline/attachment/unknown values, nested multipart behavior,
parameter case and unknown values, quoted and extended filenames, path and
platform reserved-name attacks, collisions, malformed continuations, Unicode
normalization, deceptive extensions, unsafe metadata, and size limits. RFC 2183
conformance claims require RFC 2231 and current registry review plus download
path and rendering security tests.

## Full-text MIME conformance review

The full text of [RFC 2049](https://www.rfc-editor.org/rfc/rfc2049), including
its conformance criteria, sending guidance, canonical encoding model, examples,
change history, references, and current errata page, was reviewed with the RFC
Editor's current record on 2026-12-15. RFC 2049 is Standards Track and obsoletes
RFCs 1521, 1522, and 1590. Its errata page lists verified technical Erratum
3933, which repairs an incorrect cross-reference from RFC 2049 section 2 to
RFC 2047 section 6, and held editorial Erratum 5470. The held item clarifies
that the unknown Content-Transfer-Encoding rule applies to MIME entities; apply
that behavior as already required by RFC 2045, while keeping the erratum's
status distinct from an adopted correction. RFC 2049 is a conformance profile
for the MIME family, not a standalone message transport standard. Its 1996
references include superseded RFC 821/822 and older registration mechanisms;
combine its requirements with current SMTP, Internet Message Format, MIME
updates, and IANA registries.

Implementation consequences:

- A MIME-conformant composer emits `MIME-Version: 1.0`, labels all non-plain
  US-ASCII content correctly, and encodes content when the transport cannot
  carry the selected octet domain. Readers recognize all five transfer
  encodings and treat unknown encodings or media types as opaque
  `application/octet-stream` data. Never render arbitrary binary as text or
  execute it automatically.
- Support and test at least US-ASCII `text/plain`, safe opaque fallback for
  unrecognized image/audio/video/application types, multipart mixed/alternative/
  digest behavior, and recursive `message/rfc822` structure. Unknown multipart
  subtypes map to mixed; unknown message subtypes map to opaque data. Ignore
  unknown content-type parameters without rejecting the entity.
- Apply canonicalization before transfer encoding: convert text to its declared
  character set and CRLF line form, then apply the content transfer encoding.
  Decode by reversing the transformations, while acknowledging that local-form
  reconstruction may not reproduce the origin bytes. Keep MIME message framing
  CRLF distinct from local filesystem newline conventions.
- Do not rely on isolated CR/LF, NUL, tabs, trailing whitespace, long lines, or
  non-invariant ASCII characters surviving gateways. These are interoperability
  warnings, not permission for MTAs to rewrite message data. Use encoding where
  transport constraints require it, and preserve content semantics.
- Keep separate parser, composer, decoder, and display conformance claims. RFC
  2049's user-agent criteria do not establish MTA behavior, cryptographic
  integrity, attachment safety, or interoperability with every media type.

Conformance tests must cover transfer-encoding decoding and labeling, unknown
encodings/types, MIME-Version and content-type generation, recursive entity
handling, multipart defaults, canonical CRLF processing, malformed input, safe
opaque fallback, and gateway-sensitive data. Do not claim MIME conformance
until the complete current MIME RFC/update set, character-set behavior, and
implemented media-type profile have been reconciled and tested.

## Full-text encoded-header text review

The full text of [RFC 2047](https://www.rfc-editor.org/rfc/rfc2047), including
its syntax, usage restrictions, reader behavior, conformance rules, examples,
references, and security-adjacent display guidance, was reviewed with the
current RFC Editor record and errata page on 2026-12-15. RFC 2047 is Standards
Track, obsoletes RFCs 1521, 1522, and 1590, and is updated by RFCs 2184 and
2231. RFC 2184's parameter extensions and RFC 2231's updates must be considered
when defining the accepted charset token syntax. The current errata page lists
two verified technical errata (504 and 506), three held reports (technical
5469 and editorial 2823/4913/5692), and one rejected technical report (3749).
Errata 504 and 506 repair the Q-encoding comment restriction and the missing
backslash in the `especials` grammar. Held Erratum 5469 identifies unresolved
ambiguity in the Q-encoded phrase character restriction; implement the
unambiguous Q encoding requirements (including `=` followed by two hex digits)
without presenting this held proposal as an adopted correction. RFC 2047 does
not define translation between encoded words and raw 8-bit headers; SMTPUTF8 and
RFC 6532 require a separate profile.

Implementation consequences:

- Generate encoded words only in permitted header locations: unstructured
  text fields, comments in structured fields, and phrase words. Never place
  them in addr-specs, quoted strings, `Received`, MIME parameters, or other
  structured syntax. Parse the field structure before decoding; decoding must
  not change address or delimiter structure.
- Limit each encoded word to 75 characters and each header line containing
  encoded words to 76 characters. Use only supported B or Q encoding; readers
  claiming conformance accept both for supported charsets. Each encoded word is
  self-contained and represents an integral number of octets and characters;
  never split a multibyte character or an encoded sequence across words.
- Enforce context-specific Q character restrictions, encode spaces as `_` or
  `=20`, and encode literal `=`, `?`, and `_` as required. In phrases, use the
  restricted safe alphabet and valid `=HH` escapes; encode special characters
  without turning decoded display text into syntax. Treat charset and encoding
  names case-insensitively.
- During display, remove linear whitespace only between adjacent valid encoded
  words, not between encoded and ordinary text. Unsupported charset/encoding or
  malformed encoded words must not block message handling. Display decoded
  controls safely to prevent terminal/UI side effects, and preserve the original
  header for forensic access. MIME-Version is not required to decode encoded
  words.
- Do not attempt lossy conversion from encoded words or raw 8-bit headers to
  another form unless the specific internationalization profile defines it.

Tests must cover allowed and forbidden header contexts, both encodings, RFC 2047
length limits, line folding, adjacency whitespace, phrase-specific character
restrictions, encoded word boundaries with multibyte charsets, malformed data,
unknown charsets, display controls, and unaffected address parsing. RFC 2047
conformance must be reconciled with RFCs 2184, 2231, 5322, 6532 and the selected
SMTPUTF8 profile before claims are made.

## Full-text MIME media-type review

The full text of [RFC 2046](https://www.rfc-editor.org/rfc/rfc2046), including
its collected multipart grammar, media-type definitions, security sections,
examples, and references, was reviewed with the current RFC Editor record and
errata page on 2026-12-15. RFC 2046 is Standards Track, obsoletes RFCs 1521,
1522, and 1590, and is updated by RFCs 2646, 3798, 5147, 6657, and 8098.
Those updates and the linked media-type registry must be reconciled before
freezing supported MIME behavior. Its errata page lists ten verified, two held
for document update, one reported, and one rejected report. Verified Errata 507,
508, 588, 589, 6800, and 7341 affect examples or grammar; 509, 510, 511, and
6582 are editorial. Held Erratum 6776 raises ambiguity around the CRLF required
before the first multipart boundary and must be explicitly considered in the
parser/generator profile; held Erratum 4609 is editorial. Reported technical
Erratum 8667 concerns the description of US-ASCII octets and is unresolved.
Rejected Erratum 6583 does not change the specification. Do not silently treat
held or reported errata as adopted corrections.

Implementation consequences:

- Multipart generators require a boundary of 1 to 70 permitted characters,
  never ending in space, and must ensure it cannot occur as a line prefix in
  any part. Generate no transport padding; receivers tolerate it. Parse all
  multipart subtypes with the common syntax, ignore preamble and epilogue, and
  recognize an outer delimiter at every nesting depth, including malformed or
  truncated inner entities. Apply only 7bit, 8bit, or binary transfer encoding
  to multipart/message containers.
- Preserve part boundaries and CRLF semantics exactly. A boundary delimiter
  begins at a line boundary; account for the delimiter-associated CRLF so that
  the preceding part's final line break is not lost or invented. RFC 2046's
  first-boundary wording and held Erratum 6776 require explicit interoperability
  tests for both strict generation and tolerant reception.
- Default a part without Content-Type to `text/plain`; in `multipart/digest`,
  default it to `message/rfc822`. Treat unknown multipart subtypes as mixed,
  choose the last supported `multipart/alternative` part without displaying
  duplicate alternatives automatically, and preserve the semantics of digest
  and parallel subtypes. Unknown message subtypes are treated as
  `application/octet-stream`.
- Treat `message/rfc822` as an encapsulated message whose headers relays must
  preserve. `message/partial` and `message/external-body` require 7bit encoding;
  fragmentation is line-boundary only and reassembly follows the RFC's ordered
  header merge rules. These types should not be advertised as supported until
  resource limits, duplicate fragments, integrity, and safe reassembly are
  specified and tested.
- Never automatically resolve `message/external-body` references. RFC 2046
  requires explicit user permission before fetching and describes risks from
  attacker-controlled retrieval and mail-server commands. Treat active content
  such as PostScript as untrusted; do not execute it, and enforce safe rendering,
  scanning, and resource limits for all media types.
- Preserve unrecognized media as downloadable opaque data rather than invoking
  a guessed decoder. MIME type labels, filenames, and embedded content remain
  untrusted at every display and processing boundary.

Tests must cover boundary syntax and collisions, line-prefix delimiters, nested
and truncated multiparts with outer-boundary recognition, preamble/epilogue,
empty part headers and defaults, alternative ordering, digest defaults, message
encapsulation preservation, partial reassembly limits, and safe handling of
external-body references and active content. RFC 2046 and its updates do not by
themselves complete MIME conformance; RFC 2231, 2646, 3798,
5147, 5335, 6532, 6657, 8098, and relevant registrations still require review.

## Full-text MIME header and transfer-encoding review

The full text of [RFC 2045](https://www.rfc-editor.org/rfc/rfc2045), including
its collected grammar appendix, was reviewed with the RFC Editor record and
current errata page on 2026-12-15. It is Standards Track, obsoletes RFCs 1521,
1522, and 1590, and the current RFC Editor record lists updates by RFCs 2184,
2231, 5335, and 6532. RFC 2184 and all other updates must be reconciled before
freezing the MIME implementation profile. RFC 2045's errata page lists three
verified reports, one held for document update, and one rejected report; it
lists no reported items. Verified technical Erratum 2586 removes the former
exception that excluded `Content-Disposition` from the rule to ignore
RFC 822 comments during MIME processing. Verified editorial Errata 512 and
7120 correct an ABNF separator and a spelling error. Held editorial Erratum
3442 concerns a proper-name spelling; rejected technical Erratum 3950 does
not alter the specification.

RFC 2045 defines MIME entity headers, `MIME-Version`, `Content-Type`,
`Content-Transfer-Encoding`, `Content-ID`, and `Content-Description`; it does
not define multipart boundaries or the media-type registry in full (RFC 2046),
encoded header text (RFC 2047), conformance criteria (RFC 2049), or current
extended parameter syntax (RFC 2231). Its text assumes RFC 822 with RFC 1123
modifications; this product must combine its MIME rules with current Internet
Message Format rules and their updates rather than revive superseded grammar.

Implementation consequences:

- A message generated as MIME-conformant includes `MIME-Version: 1.0` at the
  top level. Parts do not each need that field. A received other-version value
  is not assumed to conform to RFC 2045. Missing `Content-Type` defaults to
  `text/plain; charset=us-ascii`; an invalid value should receive the same
  conservative default, without trusting sniffed content as authoritative.
- Media type, subtype, and parameter names are case-insensitive. Parameter
  values are normally case-sensitive, and unknown parameters must be ignored.
  MIME comments have no semantic content. Honor verified Erratum 2586 when
  handling comments in every MIME field.
- `Content-Transfer-Encoding` defaults to `7bit`. `7bit`, `8bit`, and
  `binary` are identity labels for different octet domains; `quoted-printable`
  and `base64` are actual transforms. Never mislabel body bytes. `binary`
  requires a transport capable of carrying binary data; decide whether that
  transport is supported before advertising or emitting it.
- Composite entities (`multipart` and `message`) may use only `7bit`, `8bit`,
  or `binary` as their own transfer encoding. Apply quoted-printable/base64
  only to the inner entity that needs it. An unknown transfer encoding is
  treated as `application/octet-stream`, not decoded with a guessed codec.
- Quoted-printable generation uses uppercase hex, encodes trailing space/tab,
  preserves canonical CRLF hard breaks for text, uses `=` soft breaks, and
  keeps encoded lines at or below 76 characters. Receivers handle permitted
  transport padding and malformed input robustly with visible diagnostics.
  Base64 generation also limits lines to 76 characters and uses padding only
  for incomplete final quanta; the RFC directs decoders to ignore non-alphabet
  characters, while malformed data may warrant warning or rejection.
- Content-ID values are globally unique when generated; they are mandatory
  for `message/external-body` if that optional type is supported. MIME
  extension fields begin with `Content-`. Media type and filename values are
  untrusted input; safe rendering and attachment handling require RFC 2046,
  RFC 2183, and RFC 2231 review.

Tests must cover MIME-Version placement, case handling, defaults, comments,
unknown parameters and encodings, composite transfer-encoding restrictions,
quoted-printable and base64 boundaries and malformed input, canonical CRLF,
76-character line limits, and Content-ID uniqueness. Do not claim MIME
conformance until RFCs 2046, 2047, 2049, 2183, and 2231 and the current RFCs
5335 and 6532 have been reviewed and applicable updates/errata resolved.
