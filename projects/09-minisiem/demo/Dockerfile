# Two images from one file. "minisiem" is the SIEM. "office" also has netsentry and the invented
# data of the demo. Build them with compose.yaml, because it says where the other projects are.

FROM python:3.13-slim-trixie AS minisiem
# Without the .pyc files, because it cannot write them.
ENV PYTHONDONTWRITEBYTECODE=1
WORKDIR /app
COPY demo/requirements.txt ./
# Only wheels. They are only unpacked, but a source package runs its own code while it is built.
RUN pip install --no-cache-dir --require-hashes --only-binary :all: -r requirements.txt
# From the folders next to this project, and not from GitHub. So it is the version that you see.
COPY --from=passaudit passaudit passaudit
COPY --from=loghunter loghunter loghunter
COPY src/minisiem minisiem
COPY rules rules
# A new volume takes over the owner and the mode. /log belongs to the honeypot, and it has the same
# user there. It does not matter which container is first.
RUN install --directory --owner=10001 --group=10001 --mode=0700 /siem /data /log
USER 10001:10001
ENTRYPOINT ["python", "-m", "minisiem"]


FROM minisiem AS office
COPY --from=netsentry netsentry netsentry
COPY --from=captures captures.py ./
COPY demo/make_data.py ./
