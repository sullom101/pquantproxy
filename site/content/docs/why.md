---
title: "Why now"
weight: 3
---

A large quantum computer would break the RSA and elliptic-curve
cryptography that logins rely on today. Nobody knows when one will exist.
What is known is that the migration takes years, that some of the risk
applies to traffic you send today, and that buyers already ask how far you
are. This page explains which parts are urgent, which can wait a little,
and why pquantproxy starts with signatures anyway.

## Two different problems

| | Key exchange (encryption) | Signatures (who issued a login) |
| --- | --- | --- |
| What a quantum attacker does | Records encrypted traffic now, decrypts it later ("harvest now, decrypt later") | Forges a token or SAML response that looks like your IdP signed it |
| When the attack happens | The recording happens today; the decryption happens later | At the moment of forging, with a working quantum computer |
| Does today's traffic matter? | Yes: recorded logins and tokens can be read later | No: an old signature can't be used to forge a new one later |
| What fixes it | ML-KEM key exchange in TLS | ML-DSA (or SLH-DSA) signatures that a guard checks |
| What pquantproxy does | Its TLS listeners use hybrid ML-KEM by default (`pq-only`) | Edge countersignatures, native ML-DSA tokens, guard enforcement |

Key exchange is the urgent part. Every login, token and SAML response that
crosses a network with classical TLS today can be recorded and decrypted
once a quantum computer exists. pquantproxy's listeners refuse classical-only
clients by default, and `pquantproxy scan` tells you which of your endpoints
still accept only classical key exchange.

## Can signatures wait?

Partly, and it is worth being honest about that.

A forged signature needs a quantum computer **at the time of forging**. A
token signed with RSA today can't be harvested and forged later. So the
signature migration is less urgent than the key exchange migration.

It is also much longer, and it has to start before it is urgent:

- **Each IdP moves on its own schedule.** Your staff IdP, your customer
  IdP, a partner's SAML IdP and an old Keycloak will each add ML-DSA
  signing at a different time, and some never will. You can't switch them
  all on one day.
- **Enforcement takes months to roll out safely.** You need to find every
  client that sends tokens, every batch job, every route. Then you watch,
  fix, and switch one IdP at a time. pquantproxy's [rollout](/docs/rollout/)
  starts in monitor mode for that reason.
- **Some artifacts live a long time.** SAML assertions kept for audit,
  long-lived SCIM tokens and refresh flows outlast the day they were made.
- **Crypto agility is a capability, not a switch.** Being able to change
  signature algorithms per IdP, per route, without touching apps, is what
  lets you react when standards or threats change.
- **Buyers ask now.** Customers, auditors and the CNSA 2.0 vendor
  questionnaire ask which logins are post-quantum protected and how you
  know. "We will start when it is urgent" is a weak answer;
  a dated [evidence report](/docs/evidence/report/) is a strong one.

So: turn on post-quantum key exchange first, and start the signature
rollout in monitor mode now, so that enforcement is a config change when
you need it.

Monitor mode costs you nothing if pquantproxy fails: the guard blocks no
login, and the gateway configs it generates let requests through when no
guard answers. Enforcing is different. It puts pquantproxy, which has not
had an external audit yet, in the path of every login, against a threat
that is not here today. Until the audit, enforce only where you have
decided that trade is worth it.

## The CNSA 2.0 timeline

CNSA 2.0 is the NSA's Commercial National Security Algorithm Suite 2.0,
published in September 2022. It applies to US National Security Systems
and the vendors who sell into them, and many other buyers use it as a
reference. It names ML-KEM-1024 for key exchange and ML-DSA-87 for
signatures (plus LMS and XMSS for firmware signing).

In broad terms, the NSA's published timeline:

- asks vendors to **support and prefer** CNSA 2.0 algorithms starting
  around 2025 for the first categories (software and firmware signing, web
  browsers and servers, cloud services), with other categories following
  in later years;
- expects **exclusive use** between 2030 and 2033, depending on the
  category of equipment;
- aims to complete the transition of National Security Systems by 2035.

Check the exact dates for your product category in the NSA's own
[CNSA 2.0 FAQ](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF).
Dates and categories are set by the NSA and may be updated; this page
does not replace that document.

To match CNSA 2.0 in pquantproxy, set one switch:

```yaml
version: 2
profile: cnsa2   # ML-DSA-87 signatures, ML-KEM-1024 key exchange only
```

See [Cryptography](/docs/security/crypto/) for exactly what changes.

## Where to start

1. Run [`pquantproxy scan`](/docs/scan/) against your IdP and APIs to see what
   is classical today.
2. Try the [quickstart](/docs/quickstart/) to see an edge and a guard work.
3. Plan the [rollout](/docs/rollout/): monitor first, then enforce per IdP.
