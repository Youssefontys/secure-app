# Pinned on version and digest (MIT-03): a tag like 3.15-slim moves along with every new build of the image.
FROM python:3.15.2-slim-trixie@sha256:08a4c22c92b79ec821a7ad49768480039ee5b7accac3955228e75366e30abc8e

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

# The libpq of Debian, pinned (MIT-03, MIT-43): Debian updates it and the scan sees it. A newer version makes the build
# fail: update it then. zlib1g, libzstd1, OpenSSL, glibc and shadow on the fixed version of Debian Security
# (CVE-2026-76844, CVE-2026-85091, CVE-2026-124851, CVE-2026-107494, CVE-2026-124709, CVE-2026-136270,
# CVE-2026-150246), until the base image has it.
RUN apt-get update \
 && apt-get install --yes --no-install-recommends libpq5=17.12-0+deb13u1 zlib1g=1:1.3.dfsg+really1.3.1-1+deb13u1 \
    libzstd1=1.5.7+dfsg-1+deb13u1 \
    libssl3t64=3.5.10-1~deb13u1 openssl=3.5.10-1~deb13u1 openssl-provider-legacy=3.5.10-1~deb13u1 \
    libc6=2.41-12+deb13u6 libc-bin=2.41-12+deb13u6 \
    passwd=1:4.17.5-0+deb13u1 login.defs=1:4.17.5-0+deb13u1 \
 && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
# Only files whose sha256 is in requirements.txt (MIT-03). Then pip goes: the app does not use it, and its own copies
# of urllib3, msgpack and setuptools had known vulnerabilities.
RUN pip install --no-cache-dir --require-hashes -r requirements.txt \
 && pip uninstall --yes pip

COPY . .

# An ordinary user with a fixed id, without a shell and without write access to the code. No setuid or setgid bit on
# any program, so mount, su and passwd never run as root (MIT-42); the VEX for mount relies on this.
RUN useradd --system --no-create-home --shell /usr/sbin/nologin --uid 10001 app \
 && find / -xdev -type f -perm /6000 -exec chmod a-s {} +
USER 10001

EXPOSE 5000

# Gunicorn instead of the development server (MIT-26): 2 workers with 4 threads each, so two slow requests no longer
# block everyone (measured). No control socket: unused, and app has no home directory.
CMD ["gunicorn", "--bind", "0.0.0.0:5000", "--workers", "2", "--threads", "4", "--worker-class", "gthread", \
     "--no-control-socket", "app:app"]
