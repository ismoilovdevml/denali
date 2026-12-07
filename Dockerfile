# Static musl build, distroless runtime (~10 MB image).
FROM rust:1-alpine AS build
RUN apk add --no-cache musl-dev
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src src
COPY assets assets
COPY examples examples
RUN cargo build --release --locked && cp target/release/denali /denali

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /denali /usr/local/bin/denali
EXPOSE 8080 8443 9090
VOLUME ["/var/lib/denali"]
WORKDIR /var/lib/denali
USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/denali"]
CMD ["run", "-c", "/etc/denali/denali.toml"]
