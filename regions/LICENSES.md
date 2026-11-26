# Data licensing

The code in this repository is MIT OR Apache-2.0. The compiled region database
is a different artifact with different terms, and this file tracks them
separately rather than assuming the source license carries over.

| Source | License | Obligation |
|---|---|---|
| OurAirports | Public Domain | none |
| Natural Earth | Public Domain | none |
| `datasets/country-codes` | PDDL 1.0 | attribution requested |
| Marine Regions EEZ + land union (VLIZ) | CC BY 4.0 | attribution required |
| US Census TIGER/Line | US Government work | none; record vintage |
| UMSH metros, custom regions, overrides | MIT OR Apache-2.0 | none |

No source carries share-alike terms, so the compiled database can be shipped
inside an application under that application's own license, provided the
attributions above travel with it.

Every compiled database carries a `sources` table with the name, URL, license,
and attribution of each dataset that contributed to it, so an artifact separated
from this repository still says where it came from.

A new source with share-alike or non-commercial terms needs a human decision
before it is added, not after.

Nothing here is legal advice.
