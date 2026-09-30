#!/usr/bin/env bash
#
# Copyright 2020, Data61, CSIRO (ABN 41 687 119 230)
#
# SPDX-License-Identifier: BSD-2-Clause
#

xml_sources=$(find ../libsotapi/arch_include/*/interfaces ../libsotapi/sot_arch_include/*/interfaces -name 'object-api*.xml')
if [ -z "$xml_sources" ]; then
    echo "Unable to find object-api*.xml files"
    exit 1
fi

idl_source=$(find ../libsotapi/tools -name 'sot_idl.dtd')
if [ -z "$idl_source" ]; then
    echo "Unable to find sot_idl.dtd"
    exit 1
fi

xmllint --dtdvalid ${idl_source} --noout ${xml_sources}
