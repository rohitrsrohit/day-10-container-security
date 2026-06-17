# Container Security Checklist — Day 10

## Dockerfile Checklist

- [ ] Use Alpine or distroless base image
- [ ] Pin base image to exact version or @sha256 digest
- [ ] Use multi-stage builds to exclude devDependencies
- [ ] Create and switch to non-root USER
- [ ] Use exec form CMD: `["node", "app.js"]` not `node app.js`
- [ ] Add HEALTHCHECK instruction
- [ ] Create proper .dockerignore (exclude .env, .git, tests)
- [ ] No ENV with hardcoded secrets
- [ ] Chain RUN commands to reduce layers

## Runtime Checklist

- [ ] `--read-only` root filesystem
- [ ] `--tmpfs /tmp:rw,size=64m` for writable temp
- [ ] `--user 1001:1001` non-root user
- [ ] `--cap-drop=ALL` drop all capabilities
- [ ] `--cap-add` only what's needed
- [ ] `--no-new-privileges` prevent escalation
- [ ] `--memory` and `--cpus` limits
- [ ] `--pids-limit` prevent fork bombs
- [ ] `--network` specific network (not default bridge)
- [ ] `--security-opt seccomp=profile.json`

## CI/CD Checklist

- [ ] Trivy scan in CI pipeline (block on CRITICAL)
- [ ] Docker lint (hadolint) in CI
- [ ] Image signing (cosign)
- [ ] SBOM generation
- [ ] Scan on every push, not just main
