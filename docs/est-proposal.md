# Proposal: EST in place of SCEP for slot machine certificates

December 21, 2026 · Fred Barrie

## Summary

Slot machine manufacturers should ship every electronic gaming machine (EGM) with a factory identity and an EST client, and casino operators should run an EST service, so that machines get and renew their G2S certificates without shared secrets or manual steps. EST (Enrollment over Secure Transport, RFC 7030) would take the place of SCEP, which the GSA Network & Security Specification v2.1 requires today.

The gain is security that holds up on a casino floor:

- **No shared enrollment secrets.** A machine proves who it is with a certificate the manufacturer installed at the factory, not a challenge password typed in on the floor.
- **Mutual TLS on every request.** The machine checks it is talking to the operator’s service, and the service checks which machine is asking.
- **Renewal and CA changes without people.** Machines renew with their current certificate, and EST’s root rollover replaces the manual check GSA requires when a CA certificate expires.
- **Modern cryptography.** EST carries ECC keys, which GSA asks for whenever the protocol allows; SCEP does not.
- **Control over which machines may enroll.** Manufacturers sign the list of machines they ship to each operator and can revoke a stolen factory identity; operators can hold re-enrollment for a person’s approval.

A working reference implementation (an EST server, a simulated manufacturer CA and simulated machines) demonstrates each of these. GSA would need to add an EST service to its DHCP conventions; the rest builds on standards that already exist.

## Background: certificates on the casino floor today

Under the GSA Network & Security Specification v2.1, every EGM must support SCEP to get the certificate it uses for G2S, and its identity is fixed by convention: CN is the EGM ID (a 3-character GSA manufacturer prefix, `_`, then the manufacturer’s own scheme, e.g. `RBG_1234`) and OU is the role, `G2S_egm`. Peers accept or refuse a connection on that role, and the CA must not change CN or OU.

SCEP gives an operator two ways to admit a new machine:

- **A pre-shared secret** for automatic enrollment, which someone has to get onto each machine and which is destroyed after use.
- **Manual enrollment**: the request waits as “pending” while the machine polls (every 60 seconds by default) until someone at the CA approves it.

Renewal is automatic, in the last half of a certificate’s validity, with a new key each time. When a CA certificate expires, the specification requires the new one to be verified by hand. The machine finds the certificate service through DHCP option 43 (`gsaCM`), and certificate status through OCSP (`gsaCS`).

This works, but each weak point lands on people at the casino:

- **The secret is the identity.** Whoever holds a machine’s challenge password can enroll as that machine; nothing ties the request to the hardware.
- **Approval is blind.** A pending request says what it claims to be, not which physical machine sent it.
- **CA changes need people.** When a CA certificate expires, someone has to verify the new one by hand.
- **RSA only.** GSA says ECC should be used when the certificate-management protocol supports it; SCEP does not.
- **The manufacturer is absent.** The specification anticipates manufacturer-signed certificates alongside operator and regulator hierarchies (§2.3.1.2), but SCEP enrollment has no place for them.

## What EST is

EST is the IETF’s standard for certificate enrollment over HTTPS (RFC 7030, 2013): a device sends a certificate request over TLS and gets its certificate back, with both sides authenticated by TLS rather than by secrets inside the messages. It runs on ordinary web technology, so any TLS stack and HTTP server can carry it.

A handful of operations cover the whole lifecycle:

| Operation | What it does |
| --- | --- |
| `/cacerts` | Hands out the operator’s current CA certificates, and during a CA change the links between old and new |
| `/simpleenroll` | Issues a first certificate for a new key |
| `/simplereenroll` | Renews, authenticated with the certificate being renewed |
| `/csrattrs` | Tells the device what its request should contain |

Three features matter most here:

- **Bootstrap with a factory identity (§4.1.1).** A device that trusts nothing yet fetches the CA certificates once, checks them against a fingerprint it was given another way, and from then on talks only to that CA. It authenticates its first request with a certificate installed at manufacture: an IEEE 802.1AR device identity (IDevID).
- **Manual approval (§4.2.3).** The service can answer `202 Accepted` with `Retry-After`, and the device asks again later. This is SCEP’s “pending” with a standard retry interval.
- **Root CA rollover (§4.1.3).** A new root is published with link certificates signed by the old root and the new one, so a device that trusts the old root can verify the new one itself. No one checks it by hand.

EST is widely used outside gaming, and BRSKI (RFC 8995) builds automated onboarding on top of it using the same factory identities.

## EST compared with SCEP

EST moves the machine’s proof of identity from a shared secret to a key the manufacturer put in the hardware, and moves message protection into TLS.

|  | SCEP (GSA v2.1 today) | EST (proposed) |
| --- | --- | --- |
| First enrollment proves | Knowledge of a challenge password, or a person approves a pending request | Possession of the factory key, checked against the manufacturer’s list of machines shipped to this casino |
| Machine authenticates the service | The CA certificate, identified out of band | TLS to the operator’s CA, pinned at commissioning |
| Message protection | Requests wrapped and encrypted inside the protocol | Mutual TLS around every request |
| Key types | RSA | RSA or ECC (GSA prefers ECC where supported) |
| Renewal | Automatic, new key each time | Automatic, new key each time, authenticated with the current certificate |
| Manual approval | “Pending” plus polling | `202 Accepted` plus `Retry-After` |
| CA certificate change | Verified by hand | Rollover with link certificates, verified by the machine |
| Manufacturer’s part | None in enrollment | Factory identity, signed list of shipped machines, revocation of stolen identities |
| Standard | RFC 8894 (Informational, 2020); GSA references an earlier draft | RFC 7030 (Proposed Standard, 2013) |

The change that matters most is the first row. With SCEP, a leaked or reused challenge password lets any device enroll as a slot machine. With EST, enrolling as a machine needs that machine’s factory key, which is generated inside it and kept from leaving it, and the manufacturer’s confirmation that the machine was shipped to this casino.

## Proposed model

The manufacturer vouches for which machines exist and where they were shipped; the operator alone issues the certificates machines use for G2S.

![Manufacturers vouch for machines; operators issue their G2S certificates](est-proposal-trust-model.svg)

The manufacturer’s part ends at first enrollment: everything it sends the operator is signed and checked against the root the operator already trusts.

- **The manufacturer’s root admits machines, nothing more.** The operator trusts it only to authenticate a first enrollment from a machine on that manufacturer’s current list, never to issue G2S certificates.
- **The operator’s CA is the only issuer of G2S certificates**, so G2S hosts trust exactly what they trust today.
- **Neither party can act alone against the other.** A manufacturer can stop a factory identity from enrolling, but only the operator revokes certificates it issued; an operator can’t enroll a machine the manufacturer never shipped to it.
- **Regulators and GSA set the rules** for both: the identity conventions, the protocols and the formats exchanged.

## What manufacturers would implement

Manufacturers would add five things, most of them in the factory rather than in the machine’s game software.

1. **A factory identity in every machine.** The machine generates its own key, ideally in a secure element or TPM so it can’t be copied, and the manufacturer’s factory CA certifies it: an IEEE 802.1AR IDevID whose subject `serialNumber` is the machine’s serial. Each serial is certified once. For a GSA machine the factory also assigns the EGM ID, with the manufacturer’s GSA prefix.
2. **A root certificate for operators.** Operators trust the manufacturer’s root only for that manufacturer’s machines, and only for first enrollment.
3. **A signed list of machines for each operator.** When machines ship to a casino, the manufacturer sends that casino a list of their serials and EGM IDs, signed by a document-signing certificate (RFC 9336) under its root. The list names the casino and carries a sequence number, so it can’t be reused elsewhere or rolled back to an older version.
4. **Revocation of stolen identities.** If a factory key is copied or a machine is stolen, the manufacturer revokes its factory certificate and ships a new CRL to operators.
5. **An EST client in the machine.** It must:
   - commission against the operator’s CA only after checking a fingerprint given out of band;
   - enroll with the factory identity but a separate, new key for its operational certificate, kept across retries;
   - accept only a certificate for that key, its own serial, its own EGM ID and the `G2S_egm` role;
   - wait and retry on `202` + `Retry-After`;
   - renew with a new key before expiry, and adopt a new root only through rollover link certificates;
   - keep the factory identity through a RAM clear, which erases only the operational identity.

None of this changes G2S itself: the certificate a machine ends up with is the one GSA already specifies.

## What casino operators would provide

Operators would run an EST service in front of the CA they already use for G2S, and take over the decisions SCEP left to whoever held the challenge password.

- **The EST service and its CA.** The service issues and renews the G2S certificates; the CA behind it can be the operator’s existing one. Its own TLS certificate must not carry a G2S role, since machines connect to it as a certificate service, not a G2S host.
- **One entry per manufacturer.** Each holds the manufacturer’s root, its signed list of machines shipped to this casino, its CRL for factory certificates, and whether its machines follow the GSA identity rules. The operator’s own name in those signed lists is fixed in its configuration.
- **An approval policy.** Per manufacturer, the operator chooses which enrollments wait for a person: none, only re-enrollments of a machine that already has certificates (after a RAM clear, or a clone), or all. An approval covers one machine and one key, is used once, and lapses after 24 hours.
- **Revocation and status.** Operators revoke certificates for decommissioned or suspect machines and publish status by CRL and OCSP, signed with RSA/SHA-1 where older machines need it (GSA requires machines to accept it).
- **Discovery.** Machines find the service through DHCP option 43, which needs a GSA service name for EST (see Migration).

The operator stays in charge: a manufacturer’s revocation stops new enrollments with a factory certificate, but certificates the operator already issued keep working until the operator revokes them.

## A machine’s life under EST

From the factory to retirement, the only manual step left is confirming one fingerprint when a machine is commissioned; every other step is automatic or an explicit decision by the manufacturer or the operator.

1. **Manufacture.** The machine generates its factory key; the factory CA certifies it with the machine’s serial and EGM ID.
2. **Shipment.** The manufacturer adds the machine to the signed list for the receiving casino.
3. **Commissioning.** On the floor, the machine finds the EST service through DHCP and fetches the operator’s CA certificates. A technician confirms their fingerprint; from then on the machine talks only to that CA.
4. **First enrollment.** The machine presents its factory certificate and requests a G2S certificate for a new key. The service checks that the factory certificate isn’t revoked, that the machine is on the manufacturer’s list, and that the request asks for exactly its EGM ID and role; if the operator’s policy says so, it waits for approval.
5. **Renewal.** In the last half of the certificate’s life, the machine renews with a new key, authenticated with its current certificate. The service checks the machine is still on the manufacturer’s list.
6. **CA change.** When the operator replaces its root, machines pick up the new one through rollover link certificates at their next renewal, with no one at the machine.
7. **RAM clear.** The operational identity is erased; the factory identity survives. The machine enrolls again, the service revokes its earlier certificates, and the operator can require approval first, since this is also what a clone would do.
8. **Transfer.** The manufacturer removes the machine from one casino’s list and adds it to the other’s; the first operator revokes its certificates.
9. **Theft or cloning.** The manufacturer revokes the factory certificate, so it can’t enroll anywhere; the operator revokes the certificates it issued.
10. **Retirement.** The machine is removed from the list and its certificates are revoked.

## Proof of concept

A reference implementation in Go (repository `ffbarrie/est`) runs every step of the lifecycle above end to end, with three separate programs standing in for the three parties:

| Program | Stands in for | Does |
| --- | --- | --- |
| `estd` | The casino operator | EST service: bootstrap, renewal, approval, revocation with CRL and OCSP, root rollover |
| `vendorca` | The manufacturer | Factory CA, factory certificates with EGM IDs, signed shipment lists, factory CRLs |
| `egm` | A slot machine | EST client with the GSA G2S identity: commissioning, enrollment, renewal, rollover, RAM clear |

A fourth program, `device`, is a generic (non-gaming) device, showing the same service can enroll other equipment without GSA rules. The EST service never uses the manufacturer’s or the machine’s code; the parties exchange only the files and messages real organizations would.

It shows:

- the GSA identity rules enforced, not just requested: exact EGM ID and `G2S_egm` role, manufacturer prefixes checked;
- a cloned or unshipped machine refused, a tampered or rolled-back shipment list refused, a revoked factory certificate refused;
- re-enrollment after a RAM clear held for an operator’s approval, bound to that machine’s new key;
- a root CA replaced and the old one retired with machines following automatically;
- OCSP answers older machines can check (RSA/SHA-1).

It is tested with unit tests, fuzzing of every parser that reads outside input, mutation testing and live runs against the server, and works with a built-in CA or a real OpenSSL CA. It is a demonstration, not a product: records live in files on one server, with no high availability or tamper-evident audit log yet.

## Migration from SCEP

EST can arrive alongside SCEP rather than replace it in one step, because the certificate a machine ends up with is the same either way: same CA, same CN and OU, same key usages. G2S hosts never see which protocol issued it.

1. **GSA adds EST to the specification.** At minimum: a DHCP option 43 service name for EST next to `gsaCM`, EST as an allowed certificate-management protocol, and profiles for the factory identity and the signed list of shipped machines.
2. **Operators run EST next to SCEP**, on the same CA. Machines that speak only SCEP keep using it.
3. **New machines ship with a factory identity and an EST client.** A pilot with one manufacturer and one casino would prove the workflow before wider rollout.
4. **Machines already on the floor** keep SCEP until they are replaced, or move to EST if a software update can give them an EST client. Without a factory identity they would still need SCEP or a supervised first enrollment.
5. **GSA makes EST the preferred protocol**, and later deprecates SCEP once the installed base has turned over.

One path to explore: a machine that already holds a SCEP-issued certificate could renew it over EST, which would move it across without a new first enrollment. The proof of concept doesn’t cover that path yet.

## Open questions and risks

The protocol questions are answered by existing standards; what remains is mostly agreement between manufacturers, operators, GSA and regulators.

| Question or risk | Who decides | Notes |
| --- | --- | --- |
| Cost of a factory identity: secure element or TPM, and a factory CA on the production line | Manufacturers | A key stored in ordinary flash can be copied, which weakens every guarantee above |
| Approval of changed machine software and factory processes | Regulators and test labs | An EST client is new code in the machine |
| How the CA fingerprint reaches the technician at commissioning | GSA, operators | Could follow SCEP’s `gsaCM` `^c=` CA identifier in DHCP, or come on paper or from a handheld |
| A common format and delivery channel for signed machine lists and factory CRLs | GSA, manufacturers | The proof of concept uses JWS and PEM files; the industry needs one agreed format and a way to deliver it |
| TLS settings | GSA | GSA v2.1 requires `TLS_RSA_WITH_3DES_EDE_CBC_SHA`; EST should run with modern ECDHE suites, which GSA already allows |
| Correct time on machines | Operators | Certificate and CRL checks depend on the clock |
| Machines without a factory identity | Manufacturers, operators | They stay on SCEP or need a supervised first enrollment |
| Approval workload for floor staff | Operators | Holding only re-enrollments, not every first enrollment, keeps it small |
| Production hardening of the EST service | Operators, vendors of the service | High availability and a tamper-evident audit log are not in the proof of concept |
| Whether BRSKI vouchers (RFC 8995) would serve better than signed lists | GSA, manufacturers | BRSKI standardizes the manufacturer’s say in enrollment, but needs a manufacturer service reachable from casinos |

## Next steps

The next step is to put this in front of one manufacturer and one operator, with the proof of concept running.

1. **Review** this proposal with a manufacturer’s engineering contact and an operator’s security or slot-systems team, and collect their objections.
2. **Close the gaps the proof of concept has:** discovery through DHCP option 43, renewal of SCEP-issued certificates over EST, and a tamper-evident audit log.
3. **Draft a change request to GSA:** an EST service name for DHCP option 43, EST as a certificate-management protocol, and profiles for the factory identity, the signed machine list and the factory CRL.
4. **Run a pilot** with one manufacturer’s machines at one property, alongside SCEP, before asking for wider adoption.

## References

- [RFC 7030: Enrollment over Secure Transport](https://www.rfc-editor.org/rfc/rfc7030) (EST)
- [RFC 8894: Simple Certificate Enrolment Protocol](https://www.rfc-editor.org/rfc/rfc8894) (SCEP)
- [RFC 8995: Bootstrapping Remote Secure Key Infrastructure](https://www.rfc-editor.org/rfc/rfc8995) (BRSKI)
- [RFC 5280: Internet X.509 PKI Certificate and CRL Profile](https://www.rfc-editor.org/rfc/rfc5280)
- [RFC 6960: Online Certificate Status Protocol](https://www.rfc-editor.org/rfc/rfc6960) (OCSP)
- [RFC 7515: JSON Web Signature](https://www.rfc-editor.org/rfc/rfc7515) (JWS, the signed machine list)
- [RFC 9336: Extended Key Usage for Document Signing](https://www.rfc-editor.org/rfc/rfc9336)
- IEEE 802.1AR: Secure Device Identity (IDevID)
- GSA Network & Security Specification v2.1, released 2019-07-11 (§2.3.1.2 manufacturer-signed certificates, §2.6.4 DN conventions and roles, §2.6.6 OCSP, §2.6.7 CA certificate expiry, §2.6.8 renewal)
- Proof of concept: repository `ffbarrie/est`
