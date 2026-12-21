# Licensing notes for third-party Sub-GHz components

Evil-M5Project is released under the MIT license (see [LICENSE](./LICENSE)).

Two Sub-GHz source files originate from other projects under copyleft licenses.
This file records their provenance and the permission status for each, so the
license situation of the distributed firmware is explicit.

## src/modules/subghz/protopirate.h

- Origin: ProtoPirate, by [@RocketGod](https://github.com/RocketGod-git).
- Upstream license: GPLv3.
- Status: the author has granted this project written permission to include and
  redistribute ProtoPirate as part of Evil-M5Project under the project's MIT
  license. The project maintainer (7h30th3r0n3) holds that written permission.

A copyright holder may license their own code under any terms they choose, so
this component ships under MIT by the author's explicit grant rather than under
the upstream GPLv3 terms.

## src/modules/subghz/rf_gate.h

- Origin: gate decoders from the Bruce project (PR #2675).
- Upstream license: AGPL-3.0.
- Status: OPEN. No separate relicensing permission has been obtained from the
  Bruce author(s) for this component. Under AGPL-3.0, a combined binary that
  links this file cannot be redistributed under MIT terms without such a grant.

Until that is resolved (a written exception from the upstream author, or shipping
the affected build under (A)GPL), this component is a known licensing item to
settle before any public MIT release that includes it.

Unrelated note: the project's own gate/garage bit-level decoders
(`src/modules/subghz/bitlevel.h`, KeeLoq / Hormann / BETT / Holtek / Chamberlain)
are original MIT code by the project and are not affected by the above.
