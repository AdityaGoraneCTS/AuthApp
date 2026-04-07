package com.substring.auth.auth_app_backend.security;

import com.substring.auth.auth_app_backend.entities.Role;
import com.substring.auth.auth_app_backend.entities.User;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jws;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import lombok.Getter;
import lombok.Setter;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.stream.Collectors;

@Service
@Getter
@Setter
public class JwtService {

    private final SecretKey key;
    private final Duration accessTtl;
    private final Duration refreshTtl;
    private final String issuer;

    public JwtService(
            @Value("${security.jwt.secret}") String secret, // ✅ fixed: missing $
            @Value("${security.jwt.access-ttl-seconds}") long accessTtlSeconds,
            @Value("${security.jwt.refresh-ttl-seconds}") long refreshTtlSeconds,
            @Value("${security.jwt.issuer}") String issuer
    ) {
        // For HS256, secret must be >= 32 bytes (256 bits). Fail fast if not.
        byte[] secretBytes = secret.getBytes(StandardCharsets.UTF_8);
        if (secretBytes.length < 32) {
            throw new IllegalArgumentException("security.jwt.secret must be at least 256 bits (32 bytes) for HS256");
        }
        this.key = Keys.hmacShaKeyFor(secretBytes);
        this.accessTtl = Duration.ofSeconds(accessTtlSeconds);
        this.refreshTtl = Duration.ofSeconds(refreshTtlSeconds);
        this.issuer = issuer;
    }

    /** Create a short-lived access token with roles and email claims. */
    public String generateAccessToken(User user) {
        Instant now = Instant.now();
        List<String> roles = user.getRoles().stream()
                .map(Role::getName)
                .collect(Collectors.toList());

        return Jwts.builder()
                .header().type("JWT").and()  // optional but explicit
                .id(UUID.randomUUID().toString())
                .subject(user.getId().toString())
                .issuer(issuer)
                .issuedAt(Date.from(now))
                .expiration(Date.from(now.plus(accessTtl)))
                .claim("email", user.getEmail())
                .claim("roles", roles)
                .claim("type", "access")
                .signWith(key, Jwts.SIG.HS256)
                .compact();
    }

    /** Create a longer-lived refresh token with minimal claims. */
    public String generateRefreshToken(User user, String jti) {
        Instant now = Instant.now();
        return Jwts.builder()
                .header().type("JWT").and()
                .id(jti)
                .subject(user.getId().toString())
                .issuer(issuer)
                .issuedAt(Date.from(now))
                .expiration(Date.from(now.plus(refreshTtl)))
                .claim("type", "refresh")
                .signWith(key, Jwts.SIG.HS256)
                .compact();
    }

    /** Parse & verify a signed token; throws if invalid/expired. */
    public Jws<Claims> parseSignedClaims(String jwt) {
        return Jwts.parser()
                .verifyWith(key) // same key used to sign HS256
                .build()
                .parseSignedClaims(jwt);
    }

    public boolean isAccessToken(String jwt) {
        try {
            Claims claims = parseSignedClaims(jwt).getPayload();
            return "access".equals(claims.get("type"));
        } catch (Exception e) {
            return false;
        }
    }

    public boolean isRefreshToken(String jwt) {
        try {
            Claims claims = parseSignedClaims(jwt).getPayload();
            return "refresh".equals(claims.get("type"));
        } catch (Exception e) {
            return false;
        }
    }

    public UUID extractUserId(String jwt) {
        try {
            Claims claims = parseSignedClaims(jwt).getPayload();
            return UUID.fromString(claims.getSubject());
        } catch (Exception e) {
            return null;
        }
    }

    public String getJti(String jwt) {
        try {
            Claims claims = parseSignedClaims(jwt).getPayload();
            return claims.getId();
        } catch (Exception e) {
            return null;
        }
    }
}