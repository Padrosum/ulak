# Ulak

**Ulak** (`ulak/1`), Ruby standart kütüphanesi ve OpenSSL ile yazılmış, merkezi sunucusu olmayan, uçtan uca şifreli eşler arası (P2P) yazışma protokolü, komut satırı istemcisi ve yerel web arayüzüdür.

- Sıfır harici gem bağımlılığı (Ruby 3.4 + OpenSSL).
- Karşılıklı kimlik doğrulamalı geçici X25519 + ChaCha20-Poly1305 taşıma katmanı.
- Ara düğümlerin içeriği okuyamadığı Ed25519 imzalı uçtan uca şifreli zarflar (`e2e_msg` / `e2e_ack`).
- Yerel ağ keşfi (UDP), eş değişimi (PEX), çok atlamalı aktarım (gossip/TTL) ve çevrimdışı şifreli sakla-ve-ilet tamponu.
- `127.0.0.1` üstünde çalışan saf Ruby HTTP/SSE köprüsü ve **anti-slop** React masaüstü/web arayüzü.

Ayrıntılı protokol tasarımı için [PROTOCOL.md](PROTOCOL.md) dosyasına bakın.

## Arayüz (GUI)

Arayüz **"Mühürlü Telgraf"** tasarım diliyle (sıcak arşiv kâğıdı, karbon mürekkep, net 1px ayraçlar, zümrüt/kiremit güven göstergeleri) aşağıdaki kütüphanelerle kuruldu:

- **[@base-ui/react](https://base-ui.com)** (`Dialog`, `Tabs`, `Tooltip`)
- **[radix-ui](https://www.radix-ui.com)** (`AlertDialog`, `ScrollArea`, `Separator`)
- **[beautifului.dev](https://beautifului.dev)** (MIT, kopyala-yapıştır desenleri: `PromptBar`, `ChatThread`, `CryptoChip`)
- **[lucide-react](https://lucide.dev)** (ince çizgi ikonlar)
- React 19 + TypeScript + Vite

### Derleme ve Başlatma

```bash
cd gui
pnpm install
pnpm build
cd ..

# Terminal 1: Ali (P2P 5001, Arayüz 7401)
./bin/ulak-gui -n ali -b 127.0.0.1 -p 5001 --ui-port 7401 --no-lan --open

# Terminal 2: Ayşe (P2P 5002, Arayüz 7402)
./bin/ulak-gui -n ayse -b 127.0.0.1 -p 5002 --ui-port 7402 --no-lan -c 127.0.0.1:5001 --open
```

Köprü yalnızca `127.0.0.1` üzerinde dinler ve yabancı `Origin` başlıklarını `403` ile reddeder.

## Komut Satırı (CLI) ile Hızlı Başlangıç

### 1. İki terminalde doğrudan yazışma

```bash
# Terminal 1 (Ali)
./bin/ulak -n ali -b 127.0.0.1 -p 5001 --no-lan

# Terminal 2 (Ayşe)
./bin/ulak -n ayse -b 127.0.0.1 -p 5002 --no-lan -c 127.0.0.1:5001
```

Ardından Ali'nin terminalinde:
```text
/msg ayse Merhaba dünya!
```

### 2. Üç düğümlü ağ (arada aktarıcı düğüm)

```bash
# Terminal 1: Veli (aktarıcı)
./bin/ulak -n veli -b 127.0.0.1 -p 5000 --no-lan

# Terminal 2: Ali
./bin/ulak -n ali -b 127.0.0.1 -p 5001 --no-lan -c 127.0.0.1:5000

# Terminal 3: Ayşe
./bin/ulak -n ayse -b 127.0.0.1 -p 5002 --no-lan -c 127.0.0.1:5000
```

Varsayılan olarak PEX açıktır: Ali ve Ayşe, Veli üstünden birbirini öğrenip doğrudan bağlanır. `--no-auto-pex` verildiğinde mesajlar Veli üstünden şifreli zarf halinde aktarılır (Veli içeriği açamaz).

### 3. Aynı yerel ağda otomatik keşif

```bash
./bin/ulak -n ali
# Diğer bilgisayarda:
./bin/ulak -n ayse
```

## CLI Komutları

| Komut | Açıklama |
| --- | --- |
| `/id` | Node ID, parmak izi ve dinlenen portu gösterir |
| `/connect host:port` | Belirtilen düğüme doğrudan bağlanır |
| `/peers` | Bağlı ve bilinen düğümleri, güven durumlarını listeler |
| `/msg <hedef> <metin>` | İsim veya Node ID önekiyle şifreli mesaj gönderir |
| `/verify <hedef>` | Parmak izi doğrulanan eşe güven işareti koyar |
| `/help` | Komut listesini gösterir |
| `/quit` | Bağlantıları kapatıp temiz çıkış yapar |

Kimlik ve bilinen eşler varsayılan olarak `~/.ulak/<ad>/` altında `0700`/`0600` izinleriyle saklanır. `-d <dizin>` ile özel konum verilebilir.

## Testleri Çalıştırma

```bash
ruby -Ilib -Itest -e 'Dir["test/*_test.rb"].sort.each { |f| require File.expand_path(f) }'
```

## Bilinen Sınırlar

- NAT delme (STUN/TURN/hole-punching) yoktur; internet üstünde port yönlendirme veya tünel gerekir.
- Ara düğümler yönlendirme için gönderen/alıcı Node ID üstverisini görür.
- İlk temasta TOFU uygulanır; yüksek güvenlik için parmak izini kanal dışı karşılaştırıp `/verify` (veya GUI'deki **Doğrula** düğmesini) kullanın.
