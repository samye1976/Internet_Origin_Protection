# Origin Protection Best Practices: Defense in Depth from mTLS to VPC Origin

## Background: Why CDN + WAF Alone Isn't Enough

In a typical CDN + origin architecture, WAF is deployed at the CDN edge to defend against DDoS, CC attacks, and malicious requests. However, a commonly overlooked vulnerability is that **the origin server itself remains exposed on the public internet**.

```
Normal traffic path:
Client → CDN (WAF) → Origin (public IP/domain)

Attacker bypassing CDN:
Attacker → Origin (public IP/domain)  ← Direct attack!
```

Attackers can discover and directly attack origin servers through:
- DNS history lookups (e.g., SecurityTrails)
- Certificate Transparency Logs
- Internet-wide port scanning (e.g., Shodan, Censys)
- Origin IP leaks (misconfigurations, email headers, API responses)

Once the origin IP is exposed, CDN-layer WAF protection becomes ineffective — attackers can bypass the CDN entirely.

### Why "Dual WAF" Architecture Doesn't Work

An intuitive solution is deploying a second WAF in front of the origin (CDN WAF + Origin WAF). However, this approach has a fundamental flaw:

**The origin WAF cannot uniformly identify the real client IP of requests.** The origin receives two types of requests simultaneously:

- **CDN-forwarded requests**: The real client IP is passed via the `X-Forwarded-For` header, while the TCP source IP is a CDN node address
- **Direct internet requests**: The TCP source IP is the real client IP, with no `X-Forwarded-For` header or a forged one

These two types of requests are mixed together, putting the WAF in an impossible dilemma:
- If rules are based on **TCP source IP** — all legitimate CDN-forwarded traffic comes from a handful of CDN node IPs, making it impossible to distinguish normal users from attackers
- If rules are based on **`X-Forwarded-For`** — direct requests can forge this header, rendering the rules useless

This mixing causes WAF rules for rate limiting, geo-blocking, anti-DDoS, IP reputation, and bot management to produce significantly more false positives and false negatives, increasing operational complexity and cost without providing effective protection.

**The correct approach: ensure only CDN traffic can reach the origin, blocking all unauthorized direct connections at the network or transport layer.**

---

## Solution Overview

We recommend two origin protection approaches based on deployment scenarios:

| Scenario | Recommended Solution | Key Advantage |
|----------|---------------------|---------------|
| **Multi-CDN architecture** (origin on AWS) | CDN mTLS + ALB mTLS | Transport-layer mutual authentication, CDN-vendor agnostic |
| **CloudFront-only architecture** (origin on AWS) | CloudFront VPC Origin | Network-layer isolation, origin has no public exposure |

---

## Scenario 1: Multi-CDN + mTLS Origin Protection

### Use Cases

- Business uses multiple CDN providers (e.g., CloudFront + Cloudflare + Akamai)
- Origin deployed on AWS (e.g., ALB + EC2/ECS)
- Need to ensure only authorized CDNs can access the origin

### Why mTLS Over Other Approaches?

| Approach | Security | Complexity | Multi-CDN Compatibility | Drawbacks |
|----------|----------|------------|------------------------|-----------| 
| **Security Group allowlist** | Medium | Low | Poor | Security Group has IP address count limits, may exceed quota; CDN IP ranges change frequently; IPs can be spoofed |
| **Direct Connect** | High | High | Poor | Expensive; requires dedicated connections per CDN |
| **Custom header validation** | Low | Low | Good | Headers can be stolen or forged |
| **mTLS (Mutual TLS)** | **High** | **Medium** | **Good** | Requires certificate management |

Key advantages of mTLS:
- **Transport-layer authentication**: Identity verified during TLS handshake, cannot be forged at the application layer
- **Multi-CDN compatible**: Each CDN uses its own client certificate; origin manages trust via a single Trust Store
- **Certificate rotation**: Supports seamless certificate updates without service disruption
- **Granular control**: Issue different certificates per CDN provider; revoke any CDN's access instantly

### Architecture

```
                    ┌─────────────────────────────────────────────┐
                    │              AWS Cloud                       │
                    │                                             │
┌──────────┐       │  ┌───────────────┐      ┌──────────────┐   │
│CloudFront│──mTLS──▶│  ALB (mTLS)   │─────▶│  EC2 / ECS   │   │
│(CDN #1)  │       │  │  Trust Store  │      │   (Origin)    │   │
└──────────┘       │  │  Verify Certs │      └──────────────┘   │
                    │  └───────────────┘                          │
┌──────────┐       │         ▲                                   │
│Cloudflare│──mTLS──────────┘                                    │
│(CDN #2)  │       │                                             │
└──────────┘       │                                             │
                    │                                             │
┌──────────┐       │                                             │
│ Akamai   │──mTLS──────────┘                                    │
│(CDN #3)  │       │                                             │
└──────────┘       └─────────────────────────────────────────────┘
```

### Configuration Steps (Using CloudFront as Example)

The following walks through the end-to-end mTLS configuration using CloudFront as the CDN and ALB as the origin load balancer. The same principle applies to other CDNs (e.g., Cloudflare, Akamai) — only the CDN-side certificate presentation method differs.

#### Step 1: CloudFront Origin mTLS Configuration

CloudFront Origin mTLS allows CloudFront to present a client certificate to the origin during the TLS handshake, proving its identity.

**Prerequisites:**
- CloudFront pricing plan must be Business, Premium, or Pay As You Go
- Client certificate must be stored in AWS Certificate Manager (ACM) in `us-east-1`
- Certificate must include Extended Key Usage (EKU): TLS Client Authentication

**CLI configuration:**

```bash
# Update CloudFront Distribution Origin to enable mTLS
aws cloudfront update-distribution \
  --id E1EXAMPLE \
  --distribution-config '{
    "Origins": {
      "Items": [{
        "Id": "my-alb-origin",
        "DomainName": "origin.example.com",
        "CustomOriginConfig": {
          "HTTPSPort": 443,
          "OriginProtocolPolicy": "https-only"
        },
        "OriginMtlsConfig": {
          "ClientCertificateArn": "arn:aws:acm:us-east-1:123456789012:certificate/abc-123"
        }
      }]
    }
  }'
```

**Important notes:**
- Different origins within the same distribution can use different client certificates
- Not compatible with VPC Origins, gRPC, WebSocket, or Lambda@Edge origin triggers
- If the origin does not request a client certificate, CloudFront will not present one

#### Step 2: ALB mTLS Configuration (Origin-Side Verification)

ALB's mTLS feature validates client certificates from CDNs, ensuring only CDNs with legitimate certificates can access the origin.

**ALB mTLS modes:**

| Mode | Behavior | Use Case |
|------|----------|----------|
| **Passthrough** | ALB does not validate; passes full certificate chain to backend via headers | Backend application handles validation |
| **Verify** | ALB validates client certificate against Trust Store before forwarding | **Recommended** — authentication at ALB layer |

**Configuration (Verify mode):**

1. **Create Trust Store**: Upload CA certificates for all authorized CDNs

```bash
aws elbv2 create-trust-store \
  --name cdn-trust-store \
  --ca-certificates-bundle-s3-bucket my-certs-bucket \
  --ca-certificates-bundle-s3-key ca-bundle.pem
```

2. **Enable mTLS on ALB Listener**:

```bash
aws elbv2 modify-listener \
  --listener-arn arn:aws:elasticloadbalancing:... \
  --mutual-authentication Mode=verify,TrustStoreArn=arn:aws:elasticloadbalancing:...:truststore/cdn-trust-store
```

3. **Verify header passthrough** (optional, for backend auditing):

In Verify mode, ALB automatically adds these headers:

| Header | Content |
|--------|---------|
| `X-Amzn-Mtls-Clientcert-Serial-Number` | Certificate serial number |
| `X-Amzn-Mtls-Clientcert-Issuer` | Issuer DN |
| `X-Amzn-Mtls-Clientcert-Subject` | Subject DN |
| `X-Amzn-Mtls-Clientcert-Validity` | Validity period |
| `X-Amzn-Mtls-Clientcert-Leaf` | Leaf certificate (URL-encoded PEM) |

Backend applications can use these headers for fine-grained authorization (e.g., distinguishing between CDN providers).

After completing the CloudFront and ALB mTLS configuration, the next consideration is certificate operations management in a multi-CDN environment:

### Multi-CDN Certificate Management

ALB Trust Store supports multiple CA certificates in a single bundle file. As long as a CDN's client certificate is signed by any CA in the bundle, ALB allows the connection.

**Client certificate sources by CDN:**

| CDN | Certificate Issuance | CA Certificate Retrieval |
|-----|---------------------|-------------------------|
| CloudFront | Issued by your Private CA, imported into ACM | `aws acm-pca get-certificate-authority-certificate` |
| Cloudflare | Zone-level AOP uses your own CA; Global AOP uses Cloudflare's public CA | [authenticated_origin_pull_ca.pem](https://developers.cloudflare.com/ssl/static/authenticated_origin_pull_ca.pem) |
| Akamai | Akamai-signed (account-level CA) or Third-party CA | Control Center → CDN → mTLS Origin Keystore → Download Account CA |

**CA Bundle example (`ca-bundle.pem`):**

```pem
# CloudFront Origin mTLS CA
-----BEGIN CERTIFICATE-----
MIIDVTCCAj2gAwIBAgIRAP/kJcgq+34MhGq+...
(Your Private CA root certificate)
-----END CERTIFICATE-----
# Cloudflare Authenticated Origin Pull CA
-----BEGIN CERTIFICATE-----
MIIGCjCCA/KgAwIBAgIIV5G6lVbCLmEwDQYJ...
(Cloudflare official Origin Pull CA)
-----END CERTIFICATE-----
# Akamai Account CA
-----BEGIN CERTIFICATE-----
MIIDxTCCAq2gAwIBAgIUExampleAkamaiAcc...
(Downloaded from Akamai Control Center)
-----END CERTIFICATE-----
```

> **Format requirements**: PEM-encoded, comments start with `#` (no dashes in comments), no blank lines between certificates.

**Certificate rotation strategy:** Use dual-CA overlap — add the new CA to the bundle and update the Trust Store first, then remove the old CA after all CDN nodes have switched to new certificates.

**Revoking access:** Remove the corresponding CDN's CA certificate from the Trust Store to immediately block that CDN's origin connections.

### DDoS Protection for mTLS Architecture

In the mTLS approach, the origin ALB is still exposed on the public internet, so DDoS protection should be considered:

| Attack Layer | Protection | Description |
|--------------|------------|-------------|
| **L3/L4/L5** (SYN Flood, UDP reflection, TLS handshake flood, etc.) | AWS Shield Advanced | Associate Shield Advanced with ALB/EC2 — detects and mitigates attacks at the AWS network edge before traffic reaches the ALB |
| **L7** (HTTP Flood, CC attacks, etc.) | **mTLS itself** | Requests without a valid client certificate + private key are rejected at the TLS handshake stage, never reaching the HTTP layer |

mTLS provides an inherent advantage for L7 DDoS protection: attackers cannot send valid HTTP requests directly to the ALB from the internet — without a legitimate client certificate and private key, the TLS handshake fails and the connection is terminated at the transport layer. This means traditional L7 DDoS techniques such as HTTP Flood, CC attacks, and slow-rate attacks are completely ineffective against an ALB with mTLS verify mode enabled.

For L3/L4/L5 network-layer attacks (SYN Flood, UDP reflection, TLS handshake flood), associate AWS Shield Advanced with the ALB and backend EC2 instances. Shield Advanced performs traffic detection and automatic mitigation at the AWS network edge without requiring ALB involvement, effectively protecting against large-scale network-layer DDoS attacks.

---

## Scenario 2: CloudFront VPC Origin — Complete Origin

### Use Cases

- Using CloudFront exclusively (no multi-CDN requirement)
- Origin deployed on AWS
- Origin must have **zero public internet exposure**
- Maximum network isolation required

### Why VPC Origin Is the Most Secure Approach

VPC Origin eliminates origin exposure at the network layer:

```
Traditional architecture (at risk):
Client → CloudFront → Origin (public ALB, has public IP)
Attacker ──────────────────→ Origin (direct access via public IP)

VPC Origin architecture (secure):
Client → CloudFront ──ENI──→ Origin (private subnet ALB, no public IP)
Attacker ────────── ✗ ──────→ Origin (unreachable, no public exposure)
```

**Key advantages:**
- Origin resides in a VPC private subnet — **no public IP, no public domain**
- CloudFront connects to the origin via AWS-managed ENI (Elastic Network Interface)
- Attackers cannot discover the origin address, fundamentally eliminating direct-access attacks
- No certificate management, IP allowlists, or custom headers required

### Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                        AWS Cloud                             │
│                                                             │
│  ┌─────────────┐                                           │
│  │ CloudFront  │                                           │
│  │Distribution │                                           │
│  └──────┬──────┘                                           │
│         │ (AWS internal network, via ENI)                    │
│         ▼                                                   │
│  ┌─────────────────────────────────────────────────┐       │
│  │              VPC (Private Subnet)                │       │
│  │                                                 │       │
│  │  ┌─────────────────┐     ┌──────────────────┐  │       │
│  │  │  ALB (private)   │────▶│  EC2 / ECS       │  │       │
│  │  │  No public IP    │     │  Application     │  │       │
│  │  │  Security Group  │     └──────────────────┘  │       │
│  │  └─────────────────┘                            │       │
│  │                                                 │       │
│  │  ❌ No internet route                           │       │
│  │  ❌ No public IP                                │       │
│  │  ❌ Unreachable from outside                    │       │
│  └─────────────────────────────────────────────────┘       │
│                                                             │
└─────────────────────────────────────────────────────────────┘
```

### Configuration Steps

#### Prerequisites

1. **VPC configuration**:
   - VPC must have an Internet Gateway attached (only to identify the VPC as internet-facing, not for actual routing)
   - Origin resources in a **private subnet** (no NAT Gateway, no internet route)
   - Private subnet must have at least one available IPv4 address (for CloudFront ENI)

2. **Origin resources**:
   - Supports Application Load Balancer, Network Load Balancer, or EC2 instances
   - Resources must be in Active state

3. **Security group**:
   - After creating a VPC Origin, CloudFront automatically creates a managed security group named `CloudFront-VPCOrigins-Service-SG`
   - Origin security group must allow inbound traffic from CloudFront

#### Steps

**1. Create VPC Origin:**

```bash
aws cloudfront create-vpc-origin \
  --vpc-origin-endpoint-config \
    Name=my-vpc-origin,\
    Arn=arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/my-private-alb/abc123,\
    HTTPSPort=443,\
    OriginProtocolPolicy=https-only
```

**2. Configure origin security group (two options):**

Option A: Using CloudFront Managed Prefix List
```bash
aws ec2 authorize-security-group-ingress \
  --group-id sg-origin-xxx \
  --ip-permissions IpProtocol=tcp,FromPort=443,ToPort=443,PrefixListIds=[{PrefixListId=pl-3b927c52}]
```

Option B: Using CloudFront managed security group (stricter — only traffic from this distribution)
```bash
aws ec2 authorize-security-group-ingress \
  --group-id sg-origin-xxx \
  --ip-permissions IpProtocol=tcp,FromPort=443,ToPort=443,UserIdGroupPairs=[{GroupId=sg-cloudfront-vpc-origins-xxx}]
```

**3. Associate VPC Origin with Distribution:**

In the CloudFront Distribution's Origin configuration, select the created VPC Origin resource.

### Important Notes

- VPC Origin is **not compatible** with gRPC traffic or Lambda@Edge origin triggers
- IPv6-only subnets are not supported
- NLB as VPC Origin does not support TLS Listeners
- VPC Origin deployment takes approximately 15 minutes
- Cross-account VPC Origin sharing is supported (via AWS RAM)

### DDoS Protection: Natural Immunity

Unlike the mTLS approach, the origin in a VPC Origin architecture has no public IP address or public domain name — it is completely invisible to the internet. Attackers cannot discover the origin's address, let alone launch any form of DDoS attack against it — whether L3/L4 network-layer floods or L7 application-layer attacks. This means the origin is **naturally immune to DDoS threats**, with no need to deploy Shield Advanced or any other DDoS protection for the origin itself. All internet-facing traffic is handled by CloudFront, and DDoS protection responsibility lies entirely at the CloudFront layer (which includes AWS Shield Standard by default).

---

## Solution Comparison and Selection Guide

| Dimension | mTLS Solution | VPC Origin Solution |
|-----------|--------------|---------------------|
| **Security level** | High (transport-layer auth) | Highest (network-layer isolation) |
| **Multi-CDN support** | ✅ Supported | ❌ CloudFront only |
| **Origin public exposure** | Still requires public domain | Zero public exposure |
| **DDoS protection** | Associate Shield Advanced with ALB/EC2 for L3/L4/L5; mTLS itself blocks L7 attacks | Origin invisible — naturally immune to DDoS, no additional protection needed |
| **Certificate management** | Requires client certificate management | No certificates needed |
| **Deployment complexity** | Medium | Low |
| **Compatibility limits** | CloudFront Origin mTLS not compatible with VPC Origin/gRPC/WebSocket | Not compatible with gRPC/Lambda@Edge Origin |
| **Cost** | mTLS itself has no extra charge; Shield Advanced optional ($3,000/mo) | No additional cost |
| **Best for** | Multi-CDN, hybrid cloud | CloudFront-only, maximum security |

### Decision Tree

```
Need multi-CDN support?
├── Yes → Use mTLS (CloudFront Origin mTLS + ALB mTLS)
└── No → Using CloudFront only?
    ├── Yes → Use VPC Origin (most secure, simplest)
    └── No → Consider other CDNs' mTLS capabilities or custom origin authentication solutions
```

---

## Conclusion

The core principle of origin protection: **Make the CDN the only entry point to your origin, blocking all unauthorized direct connections at the network or transport layer.**

- For multi-CDN deployments, **mTLS is the best choice** — it authenticates at the TLS handshake level, cannot be forged at the application layer, and supports flexible certificate management across multiple CDN providers.
- For CloudFront-only deployments, **VPC Origin is the ultimate solution** — the origin has zero public exposure, and attackers cannot even discover the origin address.

Either approach is far superior to "dual WAF" architectures or simple IP allowlists. Security controls should be implemented at the lowest possible network layer, not relying on application-layer rule matching.

---

## Appendix: Related Documentation

| Topic | Link |
|-------|------|
| CloudFront Origin mTLS | https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/origin-mtls.html |
| ALB Mutual TLS Authentication | https://docs.aws.amazon.com/elasticloadbalancing/latest/application/mutual-authentication.html |
| Configuring mTLS on ALB | https://docs.aws.amazon.com/elasticloadbalancing/latest/application/configuring-mtls-with-elb.html |
| ALB Quotas (Trust Store Limits) | https://docs.aws.amazon.com/elasticloadbalancing/latest/application/load-balancer-limits.html |
| CloudFront VPC Origin | https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/private-content-vpc-origins.html |
| AWS Shield Advanced | https://docs.aws.amazon.com/waf/latest/developerguide/shield-chapter.html |
| Shield Advanced with ALB | https://docs.aws.amazon.com/waf/latest/developerguide/ddos-manage-protected-resources.html |
| AWS Certificate Manager (ACM) | https://docs.aws.amazon.com/acm/latest/userguide/acm-overview.html |
| AWS Private CA | https://docs.aws.amazon.com/privateca/latest/userguide/PcaWelcome.html |
| Cloudflare Authenticated Origin Pulls | https://developers.cloudflare.com/ssl/origin-configuration/authenticated-origin-pull/ |
| Akamai mTLS Origin Keystore | https://techdocs.akamai.com/property-mgr/docs/mtls-edge-truststore |
