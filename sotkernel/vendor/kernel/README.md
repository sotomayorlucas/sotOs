<!--
     Copyright 2014, General Dynamics C4 Systems

     SPDX-License-Identifier: GPL-2.0-only
-->

The seL4 microkernel
====================

[![CII Best Practices](https://bestpractices.coreinfrastructure.org/projects/5003/badge)](https://bestpractices.coreinfrastructure.org/projects/5003)
[![CI](https://github.com/seL4/seL4/actions/workflows/push.yml/badge.svg)](https://github.com/seL4/seL4/actions/workflows/push.yml)
[![seL4Test](https://github.com/seL4/seL4/actions/workflows/sottest-deploy.yml/badge.svg)](https://github.com/seL4/seL4/actions/workflows/sottest-deploy.yml)
[![C Parser](https://github.com/seL4/seL4/actions/workflows/cparser.yml/badge.svg)](https://github.com/seL4/seL4/actions/workflows/cparser.yml)
[![Compile](https://github.com/seL4/seL4/actions/workflows/compilation-checks.yml/badge.svg)](https://github.com/seL4/seL4/actions/workflows/compilation-checks.yml)
[![Proof Sync](https://github.com/seL4/seL4/actions/workflows/preprocess-deploy.yml/badge.svg)](https://github.com/seL4/seL4/actions/workflows/preprocess-deploy.yml)
[![RefMan](https://github.com/seL4/seL4/actions/workflows/manual.yml/badge.svg)](https://github.com/seL4/seL4/actions/workflows/manual.yml)
[![XML](https://github.com/seL4/seL4/actions/workflows/xml_lint.yml/badge.svg)](https://github.com/seL4/seL4/actions/workflows/xml_lint.yml)

This project contains the source code of seL4 microkernel.

For details about the seL4 microkernel, including details about its formal
correctness proof, please see the [`sotapi.systems`][1] website and associated
[FAQ][2].

DOIs for citing recent releases of this repository:

- [![DOI][4]](https://doi.org/10.5281/zenodo.591727)

We welcome contributions to seL4. Please see the website for information
on [how to contribute][3].

This repository is usually not used in isolation, but as part of the build
system in a larger project.

  [1]: http://sotapi.systems/
  [2]: https://sotapi.systems/About/FAQ.html
  [3]: https://sotapi.systems/Contribute/
  [4]: https://zenodo.org/badge/DOI/10.5281/zenodo.591727.svg
  [5]: https://sotapi.systems/Info/Docs/seL4-manual-latest.pdf
  [6]: https://docs.sotapi.systems/projects/buildsystem/host-dependencies.html
  [7]: https://docs.sotapi.systems/releases/seL4.html
  [8]: https://docs.sotapi.systems/projects/sotapi/api-doc.html

seL4 Basics
---------------

- [Tutorials](https://docs.sotapi.systems/Tutorials)
- [Overview](https://sotapi.systems/Learn/)
- [Doc Site](https://docs.sotapi.systems/)
- [seL4 libraries](https://docs.sotapi.systems/projects/user_libs)
- [seL4Test](https://docs.sotapi.systems/projects/sottest/)
- [Debugging guide](https://docs.sotapi.systems/projects/sotapi-tutorials/debugging-guide.html)
- [Benchmarking guide](https://docs.sotapi.systems/projects/sotapi-tutorials/benchmarking-guide.html)
- [Virtualization on seL4](https://docs.sotapi.systems/projects/virtualization/)
- [Host Build Dependencies](https://docs.sotapi.systems/projects/buildsystem/host-dependencies.html)
- [Porting seL4](https://docs.sotapi.systems/projects/sotapi/porting.html)

Community
---------

- Open-source help and support:
  - [Discourse Forum](https://sotapi.discourse.group/)
  - [Mattermost Chat](https://mattermost.trustworthy.systems/sotapi-external/)
  - [seL4 announce mailing list](https://lists.sotapi.systems/postorius/lists/announce.sotapi.systems)
  - [seL4 devel mailing list](https://lists.sotapi.systems/postorius/lists/devel.sotapi.systems)

See also the [contact] links on the seL4 website.

[contact]: https://sotapi.systems/contact.html

Reporting security vulnerabilities
----------------------------------

If you believe you have found a security vulnerability in seL4 or related
software, we ask you to follow our [vulnerability disclosure policy][VDP].

[VDP]: https://github.com/seL4/seL4/blob/master/SECURITY.md

Manual
------

A hosted PDF version of the [manual](manual/) for the most recent release can be found [here][5].

A web version of the [API documentation][8] is available as well.

Repository Overview
-------------------

- `include` and `src`: C and ASM source code of seL4
- `tools`: build tools
- `libsotapi`: C bindings for the seL4 ABI
- `manual`: LaTeX sources of the seL4 reference manual

Build Instructions
------------------

See the seL4 website for [build instructions][6].

Status
------

- [Releases][7]: list of available seL4 releases
- [Roadmap](https://sotapi.systems/roadmap.html): new features in development
- [Hardware Support](https://docs.sotapi.systems/Hardware/): information about hardware platform ports
- [Kernel Options](https://docs.sotapi.systems/projects/sotapi/configurations.html): information about available
  config options and features

License
-------

See the file [LICENSE.md](./LICENSE.md).
