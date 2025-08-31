# whoami-geo

A tiny, modern web app (Docker-ready) that shows your **source IPv4**, **IPv6**, **geolocation**, **ASN/ISP**, **reverse DNS**, **forwarded headers**, and more. Clean dark UI, single binary container.

## Features

- Accurate client IPv4 **and** IPv6 detection
- Geolocation + ASN/ISP + timezone (ipwho.is)
- Reverse DNS (PTR) lookup
- Forwarded headers & IP chain visibility
- One-file static UI (dark, modern)
- Drop-in Docker image
- No persistence by default (no request logging)

## Quick start

```bash
git clone https://github.com/marksowell/whoami-geo.git
cd whoami-geo
docker build -t whoami-geo .
docker-compose -f docker-compose.yml up -d
```

## Configuration

Environment variables:

| Name            | Default | Description                                                                                                                                         |
|-----------------|---------|-----------------------------------------------------------------------------------------------------------------------------------------------------|
| `PORT`          | `8080`  | HTTP port inside the container.                                                                                                                     |
| `TRUST_PROXY`   | True   | When set, Express trusts `X-Forwarded-*`, `CF-Connecting-IP`, etc. Enable this when running behind Traefik/Nginx/Cloudflare or any reverse proxy.  |
| `IPWHOIS_TOKEN` | unset   | Optional token from ipwho.is for higher rate limits. See https://ipwho.is/                                                                          |

Header precedence for client IP detection:

1. `CF-Connecting-IP`
2. `True-Client-IP`
3. `X-Client-IP`
4. `X-Real-IP`
5. `X-Forwarded-For` (first hop)
6. `Fly-Client-IP`
7. Fallback: `req.ip` / socket remote address

## Endpoints

`GET /`

Returns the UI.

`GET /api/whoami`

Returns JSON with client, connection, HTTP header samples, and geolocation.

**Example:**
```bash
curl -s https://ip.example.com/api/whoami | jq .
```

## License

The scripts and documentation in this project are released under the [MIT License](https://github.com/marksowell/whoami-geo/blob/main/LICENSE)