# Triage of findings, and the VEX

Every finding of HIGH or CRITICAL blocks the check, also if there is no fix yet. It only passes once there is a
decision: update, remove, shield, or a statement in [`openvex.json`](openvex.json) that the image is not affected, with
the reason (MIT-41). A statement applies to one version of a package: when a new version comes, the finding comes back,
and you decide again.

Why not on severity alone: most findings in a base image have no fix, and whether one matters depends on whether the
vulnerable code is in the image, whether it runs, and whether an attacker can reach it. The measurements behind this
are in the research report (SBOM in CI/CD, sub-question 2).

## The flow

Per vulnerability, not per finding: one vulnerability is often listed once for every package built from the same source.

1. **Is there a fix?** Update (Dependabot proposes it, MIT-33). Done.
2. **Is the component needed?** No: remove it from the image. Better than a statement: what is not there gives no new
   findings either.
3. **In CISA KEV, or an EPSS score of 0.1 or higher?** Then the same day: remove or shield. A statement alone is not
   enough.
4. **Is the vulnerable code in the image?** (`dpkg -L <package>` in the container.) No: `not_affected`,
   `vulnerable_code_not_present`.
5. **Does it run?** (The libraries the app loads, in `/proc/<pid>/maps`.) No: `not_affected`,
   `vulnerable_code_not_in_execute_path`.
6. **Does something stop an attacker?** Record that mitigation, for example in the Dockerfile: `not_affected`,
   `inline_mitigations_already_exist`.
7. **Otherwise the image is affected:** `affected`, with an `action_statement` of what you will do and when. The check
   keeps failing.

MEDIUM and LOW do not block. Step 3 applies to them too, but by hand on the kept SBoM.

## Rules for `openvex.json`

- **OpenVEX 0.2.0, with a PURL per package:** a PURL stays the same as long as the package does, unlike the serial number
  of an SBoM, which Trivy makes new on every build.
- **Always a version, without qualifiers:** otherwise a statement covers versions nobody looked at.
- **Always a reason:** a `justification` and an `impact_statement` for `not_affected`, an `action_statement` for
  `affected`. Trivy would accept a `not_affected` without one, so the step Check VEX in `CI-image.yml` checks it first.
- **No `fixed`:** whether something is fixed shows in the version, and the scan sees that itself.
- **Only through a pull request.** Raise `version` and set `last_updated` on every change.

## What it does not solve

- The check sees whether there is a reason, not whether it is right; that is up to whoever merges.
- Every new HIGH or CRITICAL blocks every pull request until there is a decision, also one that only changes text.
- A vulnerability published after the build is found by the daily Rescan (`CI-rescan.yml`) or the next pull request.
- The VEX is public: it says which vulnerabilities are in the image and why they are not reachable. The SBoM, the code
  and the image are public too.

## Sources

- OpenVEX specification v0.2.0: https://github.com/openvex/spec/blob/main/OPENVEX-SPEC.md
- Trivy, VEX as a file: https://trivy.dev/latest/docs/supply-chain/vex/file/
- CISA, Known Exploited Vulnerabilities: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- FIRST, EPSS: https://www.first.org/epss/
