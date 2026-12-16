"""ScamSpammer: a defensive toolkit for analysing scam downloaders and infostealers.

The three parts are:

* ``scamspammer.sandbox``    - detonate a sample ONCE in an isolated, sinkholed environment
* ``scamspammer.honeytokens`` - plant one set of traceable decoy loot for the sample to steal
* ``scamspammer.ioc``        - extract reportable indicators (C2 domains, IPs, wallets, hashes)

There is deliberately no code path that runs a sample repeatedly or sends data to a
third party's server in volume. See README.md, "What this tool will not do".
"""

__version__ = "0.1.0"
