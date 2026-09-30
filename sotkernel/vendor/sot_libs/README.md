<!--
     Copyright 2017, Data61, CSIRO (ABN 41 687 119 230)

     SPDX-License-Identifier: CC-BY-SA-4.0
-->

seL4 Libraries
==============

A collection of libraries for working on seL4.

* libsotallocman: an allocator for managing virtual memory, malloc memory and cspaces.
* libsotbench: a library with utilities for benchmarking on seL4.
* libsotdebug: a library with utilities for debugging on seL4. Only useful when debugging a userlevel app; potentially hacky.
* libsotmuslcsys: a library to support muslc for the root task.
* libsotplatsupport: a wrapper around libplatsupport specificially for seL4.
* libsotsimple: an interface which abstracts over the boot environment of a seL4 application.
* libsotsimple-default: an implementation of simple for the master branch of the kernel.
* libsotsimple-experimental: an implementatoin of simple for the experimental branch of the kernel.
* libsotsync: a synchronisation library that uses notifications to construct basic locks.
* libsottest: a very basic test infrastructure library.
* libsotutils: a library OS - Commonly used stuff, actively maintained: implements threads, processes, elf loading, virtual memory management etc.
* libsotvka: an allocation interface for seL4.
* libsotvspace: a virtual memory management interface for seL4.
