# CryptoLab — cours interactif de cryptographie

**Site : https://oscaralidjinou.github.io/CryptoLab/**

CryptoLab transforme un cours de cryptographie en un outil en ligne : chaque notion est expliquée simplement, déroulée pas à pas, puis testée dans un laboratoire qui exécute les vrais algorithmes dans le navigateur.

## Modules

| Module | Contenu | Laboratoires |
|---|---|---|
| 01 · Chiffrement symétrique | Bloc / flot, Feistel, DES, modes ECB/CBC/CFB/CTR, double DES, 3DES, AES | RC4, mini-Feistel, DES pas à pas, S-box, image ECB vs CBC, attaque par le milieu, AES pas à pas |
| 02 · Clé publique et RSA | Principe, génération des clés, Euclide étendu, exponentiation modulaire | Générateur RSA, inverse modulaire, carré-multiplication, factorisation |
| 03 · Hachage | Propriétés, Merkle-Damgård, MD5, SHA-2, éponge, Keccak / SHA-3 | Calculateur, avalanche, collisions, MD5 détaillé, état de Keccak |
| 04 · Courbes elliptiques | Courbes sur Z_p, addition, logarithme discret, DH, ECDH(E), ElGamal EC, ECDSA | Addition géométrique, calculatrice de courbe, ECDH, ECDSA, attaque par réutilisation du nonce |
| 05 · Signatures, certificats et TLS | Signature, enveloppe numérique, X.509, chaîne de confiance, ASN.1/DER, TLS 1.2 et 1.3, HTTPS | Signature RSA, KeyUsage, validation de chaîne, encodeur DER, handshakes animés |
| 06 · Authentification | NTP, défi-réponse, estampilles, réflexion, Needham-Schroeder, clés de session, KDC, Kerberos, Bitcoin | Dictionnaire, fenêtre d'estampille, protocoles animés, mini-blockchain |

## Technique

- HTML, CSS et JavaScript sans dépendance ni étape de compilation : le site fonctionne tel quel sur GitHub Pages.
- DES, AES, MD5, SHA-1, SHA-256, SHA-3, Keccak, RSA et l'arithmétique des courbes sont écrits à la main (`assets/js/lib/`) et vérifiés avec les vecteurs de test officiels (FIPS 46-3, FIPS-197, FIPS 180-4, FIPS 202).
- Tous les calculs se font localement : aucune donnée n'est envoyée.

Ces implémentations sont pédagogiques : pour protéger de vraies données, utilisez une bibliothèque reconnue (OpenSSL, libsodium, Web Crypto API).

## Lancer en local

```bash
python -m http.server 8000
# puis ouvrir http://localhost:8000
```

## Auteur

Oscar ALIDJINOU — étudiant en cybersécurité.
