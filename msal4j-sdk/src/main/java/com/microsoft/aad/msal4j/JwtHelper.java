// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

package com.microsoft.aad.msal4j;

import java.nio.charset.StandardCharsets;
import java.security.Signature;
import java.security.MessageDigest;
import java.io.IOException;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

final class JwtHelper {

    static ClientAssertion buildJwt(String clientId, final ClientCertificate credential,
                                    final String jwtAudience, boolean sendX5c,
                                    boolean useSha1) throws MsalClientException {

        ParameterValidationUtils.validateNotBlank("clientId", clientId);
        ParameterValidationUtils.validateNotNull("credential", clientId);

        try {
            final long time = System.currentTimeMillis();

            // Build header
            Map<String, Object> header = new HashMap<>();
            String ecAlgorithm = credential.ecSignatureAlgorithm();
            header.put("alg", ecAlgorithm == null ? "RS256" :
                    "SHA256withECDSA".equals(ecAlgorithm) ? "ES256" :
                            "SHA384withECDSA".equals(ecAlgorithm) ? "ES384" : "ES512");
            header.put("typ", "JWT");

            if (sendX5c) {
                List<String> certs = new ArrayList<>(credential.getEncodedPublicKeyCertificateChain());
                header.put("x5c", certs);
            }

            //SHA-256 is preferred, however certain flows still require SHA-1 due to what is supported server-side. If SHA-256
            // is not supported or the IClientCredential.publicCertificateHash256() method is not implemented, the library will default to SHA-1.
            String hash256 = credential.publicCertificateHash256();
            if (ecAlgorithm != null) {
                // EC assertions always use the SHA-256 leaf thumbprint in JOSE format.
                byte[] leaf = Base64.getDecoder().decode(credential.getEncodedPublicKeyCertificateChain().get(0));
                header.put("x5t#S256", base64UrlEncode(MessageDigest.getInstance("SHA-256").digest(leaf)));
            } else if (useSha1 || hash256 == null) {
                header.put("x5t", credential.publicCertificateHash());
            } else {
                header.put("x5t#S256", hash256);
            }

            // Build payload
            Map<String, Object> payload = new HashMap<>();
            payload.put("aud", jwtAudience);
            payload.put("iss", clientId);
            payload.put("jti", UUID.randomUUID().toString());
            payload.put("nbf", time / 1000);
            payload.put("exp", time / 1000 + Constants.AAD_JWT_TOKEN_LIFETIME_SECONDS);
            payload.put("sub", clientId);

            // Concatenate header and payload
            String jsonHeader = JsonHelper.writeJsonMap(header);
            String jsonPayload = JsonHelper.writeJsonMap(payload);

            String encodedHeader = base64UrlEncode(jsonHeader.getBytes(StandardCharsets.UTF_8));
            String encodedPayload = base64UrlEncode(jsonPayload.getBytes(StandardCharsets.UTF_8));

            // Create signature
            String dataToSign = encodedHeader + "." + encodedPayload;

            Signature sig = Signature.getInstance(ecAlgorithm == null ? "SHA256withRSA" : ecAlgorithm);
            sig.initSign(credential.privateKey());
            sig.update(dataToSign.getBytes(StandardCharsets.UTF_8));
            byte[] signatureBytes = sig.sign();
            if (ecAlgorithm != null) {
                signatureBytes = ecdsaDerToJose(signatureBytes,
                        "SHA256withECDSA".equals(ecAlgorithm) ? 32 :
                                "SHA384withECDSA".equals(ecAlgorithm) ? 48 : 66);
            }

            String encodedSignature = base64UrlEncode(signatureBytes);

            // Build the JWT
            String jwt = dataToSign + "." + encodedSignature;

            return new ClientAssertion(jwt);
        } catch (final Exception e) {
            throw new MsalClientException(e);
        }
    }

    private static String base64UrlEncode(byte[] data) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(data);
    }

    static byte[] ecdsaDerToJose(byte[] der, int componentSize) throws IOException {
        if (componentSize != 32 && componentSize != 48 && componentSize != 66) {
            throw new IOException("Unsupported ECDSA component size");
        }
        int[] position = {0};
        int sequenceEnd = readDerElement(der, position, 0x30, der.length);
        if (sequenceEnd != der.length) throw new IOException("Trailing ECDSA data");
        byte[] jose = new byte[componentSize * 2];
        for (int component = 0; component < 2; component++) {
            int end = readDerElement(der, position, 0x02, sequenceEnd);
            int length = end - position[0];
            if (length == 0 || length > componentSize + 1 ||
                    (der[position[0]] & 0x80) != 0 ||
                    (length > 1 && der[position[0]] == 0 && (der[position[0] + 1] & 0x80) == 0)) {
                throw new IOException("Invalid ECDSA integer");
            }
            int start = position[0] + (length == componentSize + 1 ? 1 : 0);
            if (length == componentSize + 1 && der[position[0]] != 0) {
                throw new IOException("Oversized ECDSA integer");
            }
            int unsignedLength = end - start;
            System.arraycopy(der, start, jose, (component + 1) * componentSize - unsignedLength, unsignedLength);
            position[0] = end;
        }
        if (position[0] != sequenceEnd) throw new IOException("Trailing ECDSA integers");
        return jose;
    }

    private static int readDerElement(byte[] der, int[] position, int tag, int limit) throws IOException {
        if (position[0] + 2 > limit || (der[position[0]++] & 0xff) != tag) {
            throw new IOException("Invalid ECDSA DER tag");
        }
        int first = der[position[0]++] & 0xff;
        int length;
        if (first < 128) {
            length = first;
        } else {
            int count = first & 0x7f;
            if (count == 0 || count > 2 || position[0] + count > limit) {
                throw new IOException("Invalid ECDSA DER length");
            }
            length = 0;
            for (int i = 0; i < count; i++) length = (length << 8) | (der[position[0]++] & 0xff);
            if (length < 128 || (count == 2 && length < 256)) {
                throw new IOException("Non-minimal ECDSA DER length");
            }
        }
        if (length > limit - position[0]) throw new IOException("Truncated ECDSA DER");
        return position[0] + length;
    }
}