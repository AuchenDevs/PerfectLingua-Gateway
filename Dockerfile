FROM golang:1-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /out/perfectlingua-gateway .

FROM alpine:3
RUN adduser -D -u 10001 gateway && install -d -o gateway -m 700 /data
COPY --from=build /out/perfectlingua-gateway /usr/local/bin/
USER gateway
ENV GATEWAY_LISTEN_ADDR=0.0.0.0:8090 \
    GATEWAY_ALLOW_NON_LOOPBACK=true \
    GATEWAY_STATE_FILE=/data/state.json
VOLUME /data
EXPOSE 8090
HEALTHCHECK --interval=30s --timeout=3s CMD wget -qO- http://127.0.0.1:8090/healthz || exit 1
ENTRYPOINT ["perfectlingua-gateway"]
