# Copyright 2026 Chainguard, Inc.
# SPDX-License-Identifier: Apache-2.0
#
# Remote-access violation fixture.
#
# Installs dropbear (a banned remote-access package) so the
# RemoteAccessServices OVAL check must detect the package record under
# /usr/lib/apk/db/installed and every RemoteAccessServices-backed rule
# must FAIL.
FROM cgr.dev/chainguard/wolfi-base:latest@sha256:b21adfae7b9dbb0d111b082ad484b38ec007d86b3bdc5b67b2bdeafbeebb82d1

LABEL dev.orbstack.add-ca-certificates=false

USER root

RUN apk add --no-cache dropbear
