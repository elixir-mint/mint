FROM docker.io/alpine:3.20.1

RUN apk add --no-cache \
	dante-server

# The account for username/password authentication.
RUN adduser -D -H -s /sbin/nologin mint && echo "mint:secret" | chpasswd

COPY ./sockd.conf /etc/sockd.conf

ENTRYPOINT ["sockd", "-f", "/etc/sockd.conf"]
