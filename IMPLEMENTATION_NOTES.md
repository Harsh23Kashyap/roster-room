# Implementation choices recorded before scoring

The protocol names a majority but did not give a numeric threshold. Use a strict majority, floor(n/2)+1: 3 of 4 and 4 of 6. The second policy additionally requires a claimed member with the current security role. This clarification precedes implementation outcomes.

H1 encodes ["roster-room/H1/v1", public_key_hex, sorted_roster_hex_array] with SHA-256 reduced modulo the scalar order. H0 hashes the UTF-8 encoding of ["roster-room/H0/v1", apk_hex, envelope] into G1 with DST ROSTER_ROOM_H0_BLS12381G1_XMD:SHA-256_SSWU_RO_. H2 similarly encodes ["roster-room/H2/v1", apk_hex, zero_based_index], DST ROSTER_ROOM_H2_BLS12381G1_XMD:SHA-256_SSWU_RO_. Zero-based indices instantiate the paper's publicly computable indices; the mapping is explicit and consistent, not a new cryptographic mechanism.

The diagnostic stale cache is prewarmed with each honestly signed source subset under each policy. It keys the decision by full-roster aggregate key, claimed index list, artifact digest and ASM proof, but omits epoch and roles. Cache misses use the strict ASM decision. This is deliberately nonconforming application code, not the paper verifier and not the primary baseline. Exact cryptographic memoization keys include every serialized point and hash input and cannot reuse authorization labels.

The review-record arm records the same stateless ASM decision with the gates and context, rather than inventing a different acceptance rule. Record-versus-stateless parity is required and reported. No claimed new detector or security proof.
