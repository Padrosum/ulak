# Ulak Protokol Spesifikasyonu (`ulak/1`)

**Ulak**, merkezi bir sunucu, dizin veya hesap sistemi gerektirmeden çalışan eşler arası (P2P), uçtan uca şifreli bir yazışma protokolüdür. Referans uygulaması yalnızca Ruby standart kütüphanesi ve OpenSSL kullanır; sıfır harici gem bağımlılığı vardır.

## 1. Kriptografik İlkel Yapılar

| Amaç | Algoritma |
| --- | --- |
| Kimlik ve imza | Ed25519 |
| Anahtar değişimi (taşıma ve E2E) | X25519 |
| Anahtar türetme (KDF) | HKDF-SHA256 |
| Kimlik doğrulamalı şifreleme (AEAD) | ChaCha20-Poly1305 (12B nonce, 16B tag) |
| Özet / Node ID | SHA-256 |

Tüm imzalanan ve AAD (Additional Authenticated Data) olarak bağlanan alanlar `pack_fields` ile kanonik biçimde kodlanır: her alan `[4 bayt big-endian uzunluk][ham bayt]` olarak eklenir.

## 2. Kimlik, Kimlik Kartı ve TOFU

Her düğüm iki kalıcı anahtar çifti üretir:
- `sign_key` (Ed25519): düğüm kimliği ve imzalama.
- `enc_key` (X25519): uçtan uca zarf şifreleme.

`node_id = hex(SHA-256(ed25519_sign_pub))` (64 karakter küçük harf hex).
İnsan tarafından doğrulanabilir **parmak izi**, `node_id`'nin ilk 16 hex karakterinin büyük harfli 4'lü gruplarıdır (ör. `ABCD-EF12-3456-7890`).

Her düğüm kendi **Kimlik Kartını** (`type: "card"`) imzalar:
- Alanlar: `proto`, `node_id`, `alias`, `sign_pub`, `enc_pub`, `created_at`, `sig`.
- İmza metni: `pack_fields(["ulak/1:card", node_id, alias, sign_pub, enc_pub, created_at])`.

**TOFU (Trust On First Use):**
- Düğüm ilk kez gördüğü geçerli kartı saklar.
- Aynı `node_id` için daha eski `created_at` taşıyan kartlar reddedilir (`TrustError`).
- Aynı `created_at` değeriyle farklı `enc_pub` veya `sign_pub` gelirse reddedilir (`TrustError`).
- Kullanıcı, parmak izini kanal dışı (yüz yüze, sesli vb.) teyit edip `/verify` ile işaretleyebilir.

## 3. Çerçeveleme ve 3 Aşamalı El Sıkışma (Taşıma Katmanı)

Her ağ çerçevesi `[4 bayt uint32-BE uzunluk][gövde]` biçimindedir (üst sınır: `1.048.576` bayt).

TCP bağlantısı kurulduğunda iki düğüm karşılıklı kimlik doğrulamalı geçici X25519 el sıkışması yapar:
1. **HELLO** (başlatan → yanıtlayan): `proto`, `card`, `eph_pub` (X25519), `nonce` (32B), `listen_port`, `sig` (`"ulak/1:hello"` üstünden).
2. **HELLO_ACK** (yanıtlayan → başlatan): `h1 = SHA-256(hello_bytes)` bağlanarak aynı alanlar ve `sig` (`"ulak/1:hello_ack"` üstünden).
3. **FINISH** (başlatan → yanıtlayan): `h2 = SHA-256(hello_bytes || hello_ack_bytes)` üstünden `sig` (`"ulak/1:finish"`).

El sıkışma sırasında kendine bağlantı (`peer_node_id == my_node_id`) reddedilir.
Oturum anahtarları:
- `shared = X25519(my_eph, peer_eph)` (sıfır çıktı reddedilir)
- `k_i2r = HKDF(shared, salt: h2, info: "ulak/1:init->resp")`
- `k_r2i = HKDF(shared, salt: h2, info: "ulak/1:resp->init")`

### Şifreli Çerçeve Akışı ve Anahtar Yenileme
Her uygulama mesajı şu çerçeveye sarılır: `[counter_u64_be (8B)][tag (16B)][ciphertext]`.
- `nonce = 0x00000000 || counter_u64_be`
- `aad = "ulak/1:frame" || direction_byte || counter_u64_be` (`1` = başlatan→yanıtlayan, `2` = yanıtlayan→başlatan)
- Alıcıda katı `counter == rx_counter` denetimi uygulanır (tekrar ve sıra bozulma engeli).
- `rekey_interval` (varsayılan `1000`) mesaja ulaşınca ilgili yönün anahtarı `HKDF(key, salt: "", info: "ulak/1:rekey")` ile yenilenir ve sayaç sıfırlanır.

## 4. Uçtan Uca Şifreli Zarf (`e2e_msg`) ve İmzalı Onay (`e2e_ack`)

Taşıma şifrelemesi yalnızca iki komşu arasını korur. Çok atlamalı aktarımda (ör. `Ali ↔ Veli ↔ Ayşe`) ara düğümün içeriği okuyamaması için mesaj ayrıca **uçtan uca zarfa** sarılır:
1. Gönderen mesaj başına yeni geçici X25519 anahtarı (`eph`) üretir.
2. `dh = X25519(eph, recipient_enc_pub)`
3. `salt = SHA-256(pack_fields(["ulak/1:e2e-salt", msg_id, sender_id, recipient_id]))`
4. `msg_key = HKDF(dh, salt: salt, info: "ulak/1:e2e")`
5. Rastgele 12B `nonce` ve `aad = pack_fields(["ulak/1:e2e", msg_id, sender_id, recipient_id, sent_at, eph_pub])` ile `{"body": "...", "sent_at": ...}` JSON'u ChaCha20-Poly1305 ile şifrelenir.
6. Gönderen, `SHA-256(pack_fields(["ulak/1:e2e-sig", aad, nonce, ct, tag]))` özetini Ed25519 anahtarıyla imzalar.

Alıcı zarfı açarken önce `sender_card` ile imzayı, ardından `recipient_id` eşleşmesini, sonra AEAD doğrulamasını ve UTF-8 geçerliliğini denetler. Başarılı açılışta alıcı, `e2e_ack` (`type: "e2e_ack"`, imzalı) üretip ağa bırakır.

## 5. Dağıtık Keşif, Yönlendirme ve Sakla-ve-İlet

- **Kart Yayılımı (`cards`):** Yeni doğrulanan kimlik kartları diğer bağlı eşlere yayılır; merkezi anahtar dizini gerekmez.
- **Eş Değişimi (`pex`):** Bağlı eşler bilinen `node_id` / `host:port` çiftlerini paylaşır. `auto_connect_pex: true` iken düğümler yeni öğrendikleri eşlere doğrudan bağlanmayı dener.
- **Yerel Ağ Keşfi (LAN):** İsteğe bağlı UDP yayın (`255.255.255.255:41337`) ile aynı ağdaki düğümler otomatik bulunur.
- **Gossip ve TTL:** Her zarf/ACK `ttl` (varsayılan `6`) ile taşınır. `seen` önbelleği (en çok `4096` kayıt) döngü ve tekrarları engeller.
- **Şifreli Sakla-ve-İlet:** Ara düğümler henüz hedefe ulaşmamış şifreli zarfları bellekte tamponlar (en çok `256` zarf, `3600` sn ömür). Yeni bir düğüm bağlandığında bekleyen zarflar ona aktarılır; ilgili `e2e_ack` görüldüğünde tampon temizlenir.

## 6. Tehdit Modeli ve Bilinen Sınırlar

**Sağlananlar:**
- Ara düğümlere karşı mesaj içeriğinin gizliliği ve bütünlüğü (E2E AEAD + Ed25519 imza).
- Bağlantı düzeyinde ileri gizlilik (geçici X25519 el sıkışma + simetrik anahtar yenileme).
- Tekrar, sıra bozulma ve kimlik kartı geri-tarihleme koruması.

**Bilinen Sınırlar:**
- Ara düğümler yönlendirme ve sakla-ve-ilet için `sender_id`, `recipient_id` ve `msg_id` üstverisini görür (onion routing / karışım ağı yok).
- İlk bağlantıda TOFU uygulanır; aktif MITM riskine karşı parmak izi `/verify` ile kanal dışı doğrulanmalıdır.
- Tam Double Ratchet yoktur; uzun süreli statik `enc_key` ele geçirilirse geçmişteki E2E zarfları açılabilir (taşıma katmanı bundan ayrı olarak geçici X25519 kullanır).
- NAT traversal (STUN/TURN/hole-punching) yoktur; internet üstü doğrudan bağlantı için port yönlendirme veya tünel gerekir.
- Grup sohbeti/odalar `ulak/1` kapsamında değildir.
