# syntax=docker/dockerfile:1.7
# Agente de licencia iaframe-licd para Linux. Binario estático de Go sobre distroless: sin shell ni intérprete.
#   docker build -t iaframe-licd .
#   docker run -d --device /dev/tpmrm0 -v licd-estado:/var/lib/iaframe-licd -v licd-socket:/run/iaframe-licd \
#              -v /etc/machine-id:/etc/machine-id:ro iaframe-licd
FROM --platform=$BUILDPLATFORM golang:1.26 AS compilacion
ARG TARGETOS TARGETARCH VERSION=dev
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/iaframe-licd ./cmd/iaframe-licd

# Como root: /dev/tpmrm0 es root:tss 0660 y product_uuid de /sys/class/dmi solo lo lee root
FROM gcr.io/distroless/static-debian12
COPY --from=compilacion /out/iaframe-licd /usr/local/bin/iaframe-licd
VOLUME ["/var/lib/iaframe-licd", "/run/iaframe-licd"]
ENTRYPOINT ["/usr/local/bin/iaframe-licd"]
CMD ["servir"]
