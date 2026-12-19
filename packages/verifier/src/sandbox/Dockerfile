# Base image for DockerSandbox (`packages/verifier/src/sandbox/docker-sandbox.ts`).
#
# It is deliberately tiny: Node 22 + git + npm (and corepack for pnpm), nothing
# else. The sandbox container itself is started with `--network=none`,
# `--read-only`, `--memory`, `--cpus`, `--pids-limit`, `--init` and a tmpfs
# `/tmp`; this image must not contain anything the sandbox does not need.
#
# Build (the DockerSandbox does this automatically when the image is missing):
#   docker build -t proofgate/sandbox:node22 -f packages/verifier/src/sandbox/Dockerfile packages/verifier/src/sandbox
FROM node:22-alpine

# git: `git apply` / `git checkout` inside the sandbox (the verification loop
# drives both). corepack: lets a pnpm repository be installed in the dependency
# cache without shipping a second package manager.
RUN apk add --no-cache git && corepack enable

# The container root filesystem is read-only at run time, so everything
# writable must live on /tmp (a tmpfs) or on the mounted scratch workspace.
ENV HOME=/tmp \
    TMPDIR=/tmp \
    npm_config_cache=/tmp/.npm

WORKDIR /scratch
