# Two images from one file. "firewall" closes the network, and "honeytrap" is the honeypot.
# Do not start them by hand. The walls around them are in compose.yaml.

FROM python:3.13-slim-trixie AS firewall
RUN apt-get update \
    && apt-get install --yes --no-install-recommends nftables \
    && rm -rf /var/lib/apt/lists/*
COPY firewall.nft /firewall.nft
# If the rules cannot be loaded, it ends here, and the honeypot never starts. If they are loaded,
# it only has to stay: the network exists as long as this container.
CMD ["sh", "-c", "nft --file /firewall.nft && exec sleep infinity"]


FROM python:3.13-slim-trixie AS honeytrap
# Without the .pyc files, because it cannot write them.
ENV PYTHONDONTWRITEBYTECODE=1
WORKDIR /app
COPY requirements.txt ./
# Only wheels. They are only unpacked, but a source package runs its own code while it is built.
RUN pip install --no-cache-dir --require-hashes --only-binary :all: -r requirements.txt
COPY src/honeytrap honeytrap
# The only place where it can write. A new volume takes over the owner and the mode.
RUN install --directory --owner=10001 --group=10001 --mode=0700 /log
USER 10001:10001
# --contained is here and not in CMD, so nobody loses it by accident with other options.
ENTRYPOINT ["python", "-m", "honeytrap", "run", "--contained", "--host", "0.0.0.0", "--log", "/log/events.jsonl"]
CMD ["--http", "8080", "--ssh", "2222"]
