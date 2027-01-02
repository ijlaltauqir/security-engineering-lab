# Two images from one file. "zerogate" is the gate. "demo" has the fake programs to try it.

# No shell, no package manager, and no library: only certificates of CAs, time zones and a list of users. So who
# breaks into the gate finds no tools there.
FROM gcr.io/distroless/static-debian13:nonroot AS distroless


FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY cmd cmd
COPY internal internal
# Without cgo, the programs need no C library, and there is none. With -trimpath, the folder here makes no
# difference. So everybody who builds this with the same version of Go gets the same bytes.
RUN CGO_ENABLED=0 go build -trimpath -buildvcs=false -o /out/ ./cmd/...
COPY --from=distroless /var/lib/dpkg/status.d /packages
# Everything for the two images is in these folders. /log and /certs are the only places where somebody can write,
# and a new volume takes over the owner and the mode.
RUN mkdir -p /image/log /demo/certs \
    && chown 65532:65532 /image/log /demo/certs \
    && chmod 0700 /image/log /demo/certs \
    && cp /out/zerogate /image/ \
    && cp /out/echo /out/fakeca /out/fakeidp /demo/ \
    && /out/sbom --packages /packages /out/zerogate > /image/zerogate.cdx.json


FROM distroless AS demo
COPY --from=build /demo /
USER 65532:65532


FROM distroless AS zerogate
COPY --from=build /image /
USER 65532:65532
EXPOSE 8443
ENTRYPOINT ["/zerogate"]
CMD ["run", "--config", "/settings/zerogate.json"]
