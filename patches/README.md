# Патч libcrypto/libssl (OpenSSL 4.x)

Часть функциональности `gost-provider` нельзя реализовать в границах
провайдерного API OpenSSL 3.0+ (`OSSL_OP_*`): она требует прямой правки
libcrypto/libssl. Все нужные правки для одной версии OpenSSL собраны в
один файл:

| Файл | Версия OpenSSL |
|---|---|
| `openssl-4.1.1.patch` | 4.1.1 (тег `openssl-4.1.1`) |
| `openssl-4.0.4.patch` | 4.0.4 (тег `openssl-4.0.4`) |

Имя патча отражает полную версию OpenSSL, к которой он применяется. Под
новую версию OpenSSL заводится новый файл с соответствующим именем.

Описание ниже (группы изменений) общее для всех патчей. Где патчи
различаются, это сказано в «Отличия патчей по версиям».

### Отличия патчей по версиям

**4.1.1.** Здесь от патча 4.0.x три отличия.

- **Бэкпорты из master не нужны.** Коммиты `e6c4b93`, `297dcb9`,
  `b9ab1f3`, `3f7640a`, `e3387d3` (группа 5, «Перенос из master») уже
  входят в 4.1. Поэтому в патче нет `apps/cms.c`,
  `crypto/asn1/a_verify.c`, `crypto/x509/x509_set.c`,
  `crypto/x509/x509_vfy.c`, `ssl/statem/statem_clnt.c`. В
  `x_algor.c`, `cms_sd.c`, `cms_lib.c` и `cms_enc.c` остались только
  собственные правки (группы 6 и 7).
- **Таблицы объектов генерируются при сборке.** В 4.1 они больше не
  хранятся в git: `include/openssl/obj_mac.h`,
  `crypto/objects/obj_dat.h` и `obj_xref.h` собираются из `objects.txt`,
  `obj_mac.num` и `obj_compat.h`. Патч правит только эти исходники и
  `fuzz/oids.txt`. Номера NID другие: `magma-mgm` 1504,
  `kuznyechik-mgm` 1505, `id-Gost28147-89-CryptoPro-KeyWrap` 1506,
  `id-Gost28147-89-None-KeyWrap` 1507. Номера 1502–1503 в 4.1 заняты.
  Провайдер ссылается на NID только через заголовки, поэтому собирается
  под каждую версию отдельно.
- **Адаптация к изменениям 4.1:**
  - `ssl/t1_lib.c` (`tls12_sigalg_allowed()`, группа 4). В 4.1 появился
    DTLS 1.3, и стоковая проверка ГОСТ-алгоритмов подписи стала общей
    для (D)TLS 1.3. Патч, как и раньше, сужает её до ГОСТ Р 34.10-2001
    только для TLS. В DTLS алгоритмы ГОСТ Р 34.10-2012 по-прежнему
    запрещены в DTLS 1.3, как в стоке: ГОСТ-наборов для DTLS 1.3 патч не
    вводит, TLSTREE работает только для `!isdtls`.
  - `ssl/record/methods/tls13_meth.c`. Блоки TLSTREE стоят после
    появившейся в 4.1 инициализации шифра номеров записей DTLS 1.3, а
    перед `tls_increment_sequence_ctr()` сохранено стоковое условие
    `!isdtls`.
  - `crypto/evp/evp_lib.c`. В `evp_cipher_cache_constants()` 4.1 есть
    `no_store`; патч добавляет к нему параметр `cipher-with-mac`
    (`params[12]`).
  - `include/openssl/cms.h.in`. `CMS_VERIFY_PARTIAL` (`0x800000`) в 4.1
    уже есть, `CMS_KEY_AGREE` (`0x1000000`) стоит рядом.
  - `crypto/cms/cms_prov.c`. Вместо объявленной в 4.1 устаревшей
    `ASN1_STRING_length()` используется `ASN1_STRING_get_length()`.

**Провайдер и 4.1.** В 4.1 устаревшими объявлены `ASN1_STRING_length()`,
`ASN1_STRING_set()` и `ASN1_BIT_STRING_set()`. Провайдер написан под
новый API: `ASN1_STRING_get_length()`, `ASN1_STRING_set1_data()` и
`ASN1_BIT_STRING_set1()`. Последняя есть уже в 4.0, а для первых двух
`include/gost/compat.h` на OpenSSL < 4.1 подставляет макросы, которые
вызывают старые функции. Поэтому один и тот же код провайдера
собирается с `-Werror` против 4.0.x и 4.1.x. Заголовок помогает только
провайдеру: правка в `cms_prov.c` (см. выше) нужна, потому что это код
самого OpenSSL.

## Применение

Патч в формате `git diff`, применяется из корня дерева исходников OpenSSL:

```sh
V=4.1.1   # или 4.0.4
git clone --depth 1 -b openssl-$V https://github.com/openssl/openssl.git
cd openssl
patch -p1 < /path/to/gost-provider/patches/openssl-$V.patch
# или: git apply /path/to/gost-provider/patches/openssl-$V.patch
```

Дальше OpenSSL собирается как обычно. Пример полной сборки —
`.github/build-openssl.sh`.

Файл патча — `git diff` от тега `openssl-$V` до дерева с изменениями: по
одной секции на файл, файлы по алфавиту, хэши в строках `index` настоящие.
После правки патча вручную его стоит перегенерировать так же:

```sh
git clone -q -b openssl-$V https://github.com/openssl/openssl.git o && cd o
git apply /path/to/gost-provider/patches/openssl-$V.patch
git add -A && git commit -q -m gost
git -c core.abbrev=7 diff openssl-$V HEAD > /path/to/gost-provider/patches/openssl-$V.patch
```

Провайдер собирается только против заголовков OpenSSL с патчем и
работает только в OpenSSL с патчем (см. «Признак патча»).

## Признак патча

Отдельной версии у патча нет: провайдер поставляется вместе с патчами для
поддерживаемых версий OpenSSL, и каждый патч сделан под одну версию.
Поэтому какой именно патч применён, однозначно следует из версии OpenSSL.
Патч даёт два признака — для сборки и для работы.

**При сборке** — макрос `OPENSSL_GOST_PATCH` (значение `1`) в
`include/openssl/opensslv.h` (шаблон `opensslv.h.in`). `CMakeLists.txt`
проверяет его наличие и без него завершает конфигурацию с ошибкой;
`source/provider.c` без него не компилируется. Минимальная версия
OpenSSL — 4.0, верхняя граница не проверяется.

**При загрузке** — параметр ядра `gost-patch`
(`OSSL_PROV_PARAM_CORE_GOST_PATCH`), который ядро с патчем
(`crypto/provider_core.c`, `core_get_params()`) отдаёт провайдеру со
значением `OPENSSL_FULL_VERSION_STR`, например `"4.1.1"`. Стоковое ядро
незнакомый параметр не заполняет. Провайдер при инициализации
запрашивает его и, если параметра нет, отказывается загружаться
(`OSSL_provider_init()` возвращает ошибку `openssl not patched for
gost-provider`; в текст ошибки попадают версия OpenSSL, под которую
собран провайдер, и версия OpenSSL, в который его загрузили). Причина
проверки — провайдер полагается на то, что патч добавляет в
libcrypto/libssl (NID, имена параметров, пути в коде) не только при
сборке, но и при работе: в OpenSSL без патча он вёл бы себя
непредсказуемо.

Версия OpenSSL при загрузке пока не сверяется: провайдер загружается в
любой OpenSSL с патчем. Проверка совпадения значения `gost-patch` с
версией, под которую собран провайдер (ошибка `openssl version
mismatch`), реализована, но закомментирована в
`gost_provider_check_core()` (`source/provider.c`) — оставлена на
будущее.

В коде провайдера зависимость от версии OpenSSL выражается обычными
средствами:

```c
#ifdef OPENSSL_GOST_PATCH                    /* к OpenSSL применён патч */
...
#endif
#if OPENSSL_VERSION_PREREQ(4, 1)             /* и/или: OpenSSL 4.1 или новее */
...
#endif
```

## Группы изменений

Ниже правки патча разбиты на логические группы. У каждой группы указаны
затронутые файлы. Некоторые файлы (`crypto/evp/evp_enc.c`,
`util/perl/OpenSSL/paramnames.pm`, `crypto/cms/*`, `crypto/asn1/x_algor.c`)
правятся в нескольких группах, в разных местах. Сводная таблица «файл →
группы» приведена в конце.

### 0. Признак патча

**Файлы:** `include/openssl/opensslv.h.in`, `crypto/provider_core.c`,
`util/perl/OpenSSL/paramnames.pm`.

Макрос `OPENSSL_GOST_PATCH` и параметр ядра `gost-patch` — см. раздел
«Признак патча» выше.

### 1. Трансляция ctrl-кодов шифров в `OSSL_PARAM`

**Файлы:** `crypto/evp/evp_enc.c`, `util/perl/OpenSSL/paramnames.pm`.

**Назначение:** трансляция ГОСТ-специфичных ctrl-кодов
(`EVP_CIPHER_CTX_ctrl()`) в провайдерные `OSSL_PARAM`. Используется
несколькими алгоритмами провайдера и не относится ни к TLS, ни к PKCS12
отдельно.

Составляющие:
1. `EVP_CTRL_KEY_MESH` → `OSSL_CIPHER_PARAM_KEY_MESH` (uint) — перевыработка
   ключа шифрования каждые 1024 блока (CryptoPro key meshing, RFC 4357 §5).
2. `EVP_CTRL_SET_SBOX` → `OSSL_CIPHER_PARAM_SBOX` (utf8_string) — выбор
   таблицы замен ГОСТ 28147-89/Магма. В отличие от Кузнечика, S-box у
   ГОСТ 28147-89 не фиксирован стандартом и различается между
   CryptoPro-профилями (TC26, CryptoPro-A/B/C/D и др.), поэтому выбирается
   на лету, а не зашит в реализацию.
3. `EVP_CTRL_PROCESS_UNPROTECTED` → `OSSL_CIPHER_PARAM_UNPROTECTED`
   (`OSSL_PARAM_OCTET_PTR`, указатель на `STACK_OF(X509_ATTRIBUTE)`: при
   расшифровании шифр читает атрибуты, при шифровании добавляет свой) —
   передача unprotected-атрибутов CMS (RFC 5652 §5.1) шифру. Нужна для CMS
   EnvelopedData/EncryptedData (группа 6).

**Причина:** начиная с OpenSSL 3.0 параметры шифру передаются через
`OSSL_PARAM`, а не через ctrl. Код, вызывающий эти ctrl-коды (унаследован
из gost-engine, используется в т.ч. в `cms_env.c`/`cms_enc.c`), обращается
к ним по-старому. Транслятор `EVP_CIPHER_CTX_ctrl()` должен знать каждый
ctrl-код и заворачивать его в соответствующий `OSSL_PARAM`. Стоковый
OpenSSL ГОСТ-специфичных ctrl-кодов не знает: без патча такие вызовы молча
ни к чему не приводят, провайдер параметр не получает.

### 2. PKCS12 PBE для OMAC-шифров

**Файлы:** `crypto/evp/evp_enc.c`, `crypto/evp/evp_lib.c`,
`crypto/pkcs12/p12_decr.c`, `util/perl/OpenSSL/paramnames.pm`.

**Назначение:** поддержка комбинированных алгоритмов шифр+MAC
(CTR-ACPKM-OMAC, RFC 9337 §7.3) внутри PKCS12 PBES2 (`openssl pkcs12
-keypbe/-certpbe kuznyechik-ctr-acpkm-omac`/`magma-ctr-acpkm-omac`) и
HMAC-Стрибог в качестве PRF для PBKDF2.

Составляющие:
1. `EVP_CTRL_PBE_PRF_NID` → `OSSL_PARAM` (`evp_enc.c`) — позволяет
   провайдеру сообщить `PKCS5_v2_PBE_keyivgen_ex()`, что для PBKDF2 вместо
   HMAC-SHA256 по умолчанию нужен HMAC на основе Стрибог
   (`md_gost12_256`/`_512`), как требует ГОСТ-профиль PBES2.
2. `EVP_CIPH_FLAG_CIPHER_WITH_MAC` в `evp_cipher_cache_constants()`
   (`evp_lib.c`) и фолбэк на `mac_len` в `PKCS12_pbe_crypt_ex()`
   (`p12_decr.c`). Стоковый код считает размер выходного буфера как
   `inlen + block_size` и добавляет место под MAC, только если у шифра
   выставлен флаг `EVP_CIPH_FLAG_CIPHER_WITH_MAC`. Без флага буфер под
   OMAC-тег оказывается на `mac_len` байт меньше нужного — переполнение
   буфера при экспорте OMAC-варианта (подтверждено под ASan).
3. Константа `OSSL_CIPHER_PARAM_CIPHER_WITH_MAC` (`"cipher-with-mac"`) в
   общем реестре параметров `paramnames.pm`.

**Причина:** OMAC-варианты — не AEAD-режим с готовой поддержкой в libcrypto
(как GCM), а провайдер-специфичная комбинация шифр+MAC. Стоковый
PKCS12-код не может для неё ни посчитать размер выходных данных, ни
переопределить PRF для PBKDF2.

### 3. Реестр OID/NID

**Файлы:** `crypto/objects/objects.txt`, `crypto/objects/obj_dat.h`,
`crypto/objects/obj_mac.num`, `crypto/objects/obj_compat.h`,
`include/openssl/obj_mac.h`, `fuzz/oids.txt`. В 4.1 `obj_dat.h` и
`obj_mac.h` генерируются при сборке, и в `openssl-4.1.1.patch` их нет.

**Назначение:** заводит объекты ГОСТ, которых нет в объектной базе OpenSSL:
- `magma-mgm`/`kuznyechik-mgm` — AEAD-режимы MGM для TLS 1.3 (группа 4).
  Только NID, без OID: в перечне OID ТК 26 для MGM идентификаторов нет,
  libssl нужен лишь NID.
- `id-Gost28147-89-CryptoPro-KeyWrap`/`-None-KeyWrap` (OID по RFC 4357
  §11.2) — обёртка CEK для CMS KARI. Нужны провайдеру
  (`ciphers/keywrap.c`, `exchange/keyexch.c`).

Также содержит guard-фикс в `obj_compat.h`/`obj_mac.h`: отдельный макрос
`GOST_OBJ_COMPAT_H` вместо переиспользованного `OPENSSL_NO_DEPRECATED_3_0`.

**Причина:** OID — часть статической объектной базы OpenSSL
(`objects.txt` → `obj_dat.h`/`obj_mac.h`/`obj_mac.num`), которую провайдер
расширить не может. Провайдер регистрирует реализации алгоритмов, но не
может завести новый числовой OID, неизвестный libcrypto: без записи в
`objects.txt` констант `NID_magma_mgm`/`NID_kuznyechik_mgm`/
`SN_id_Gost28147_89_CryptoPro_KeyWrap` не существует, и код, ссылающийся на
них по имени, не собирается.

### 4. TLS 1.2/1.3 криптонаборы

**Файлы:**
- libssl: `ssl/s3_lib.c`, `ssl/ssl_ciph.c`, `ssl/ssl_local.h`,
  `ssl/t1_lib.c`, `ssl/t1_trce.c`, `ssl/tls13_enc.c`,
  `ssl/statem/statem_lib.c`, `ssl/statem/statem_srvr.c`;
- record layer: `ssl/record/rec_layer_s3.c`,
  `ssl/record/methods/tls13_meth.c`, `ssl/record/methods/tls_common.c`,
  `ssl/record/methods/recmethod_local.h`;
- libcrypto: `crypto/evp/evp_enc.c`, `crypto/evp/digest.c`,
  `crypto/evp/ctrl_params_translate.c`, `util/perl/OpenSSL/paramnames.pm`;
- заголовки: `include/openssl/evp.h`, `include/openssl/tls1.h`,
  `include/internal/tlssigalgs.h`.

**Назначение:** ГОСТ-криптонаборы в TLS — TLS 1.2 CTR-ACPKM-OMAC
(Р 1323565.1.020) и TLS 1.3 MGM (Р 1323565.1.030).

Составляющие:
1. Регистрация криптонаборов (`ssl/s3_lib.c`, `include/openssl/tls1.h`) —
   таблица `{0xC1,0x03}`…`{0xC1,0x06}` и связанные параметры.
2. TLSTREE — трансляция ctrl-кодов `EVP_CTRL_TLSTREE`/
   `EVP_CTRL_SET_TLSTREE_PARAMS`/`EVP_MD_CTRL_TLSTREE` в `OSSL_PARAM` (тот же
   принцип, что в группе 1, но для передиверсификации ключа на каждую
   TLS-запись, Р 1323565.1.020 §10.1.2.3): `OSSL_CIPHER_PARAM_TLSTREE`,
   `OSSL_CIPHER_PARAM_TLSTREE_MODE`, `OSSL_DIGEST_PARAM_TLSTREE`. Имена
   (`"tlstree"`) совпадают с openssl/openssl#29921 — открытым PR о GOST
   TLS 1.2 через провайдер, где libssl задаёт параметры сам, без ctrl.
   Провайдер всегда получает номер самой записи: `tls1_cipher()` при
   отправке вызывает `EVP_CTRL_TLSTREE` уже после того, как MAC увеличил
   номер, и передаёт `arg` 1 — трансляция в `evp_enc.c` в этом случае
   вычитает единицу (в PR #29921 этот признак передаётся через
   `data_size` параметра).
3. Record layer (`ssl/record/**`) — TLS 1.3: implicit-nonce AEAD для MGM и
   TLSTREE в `tls13_meth.c`, режим TLSTREE (S/L) из `algorithm2` в
   `rec_layer_s3.c`. Записи TLS 1.2 CTR_OMAC обрабатывает стоковый
   `tls1_meth.c` без изменений (MAC-then-encrypt: `magma-mac`/
   `kuznyechik-mac` + `magma-ctr-acpkm`/`kuznyechik-ctr-acpkm`, TLSTREE —
   в провайдере). В `ssl_ciph.c` эти MAC, как и `gost-mac`/`gost-mac-12`,
   включаются по наличию одноимённого ключевого дайджеста у провайдера,
   а не отключаются безусловно, как в стоке.
4. Алгоритмы подписи (`ssl/statem/statem_lib.c`, `ssl/t1_lib.c`,
   `ssl/tls13_enc.c`) — регистрация ГОСТ Р 34.10-2012 для TLS-хендшейка.
5. Группы по умолчанию (`ssl/t1_lib.c`, `TLS_DEFAULT_GROUP_LIST`) — перед
   `ffdhe` добавлен кортеж `?GC256A:…:?GC512C`. В OpenSSL 3.0–3.4
   ГОСТ-группы входили в `supported_groups_default`, в 3.5 их заменила
   строка `DEFAULT`, где их нет. Без этого сервер без явно заданных групп
   (`s_server` без `-groups`) отвергает key_share GC256A/GC512A клиента
   (`no suitable key share` → `handshake_failure`), а клиент по умолчанию
   не объявляет ГОСТ-группы ГОСТ-серверу.
6. Серверный ClientKeyExchange TLS 1.2 (`ssl/statem/statem_srvr.c`,
   `tls_process_cke_gost()`) — удалён вызов
   `EVP_PKEY_CTX_ctrl(..., EVP_PKEY_CTRL_PEER_KEY, 2, NULL)`, которым
   libssl спрашивал у engine, использовался ли для обмена ключ из
   сертификата клиента (тогда `no_cert_verify = 1`). Для этого ctrl в
   `ctrl_params_translate.c` нет трансляции в `OSSL_PARAM`, поэтому с
   ключом провайдера вызов всегда возвращал -2 и оставлял в очереди
   ошибок `EVP_R_COMMAND_NOT_SUPPORTED` после успешного ClientKeyExchange.
   Рукопожатие от этого не ломалось (`SSL_get_error()` в 4.x смотрит на
   `statem.error_state`), но приложение, проверяющее `ERR_peek_error()`,
   видело ложную ошибку. Так же поступают gost-engine
   (`patches/openssl-tls1.2.patch`, gost-engine/engine#550) и
   openssl/openssl#29921.
7. Имена для трассировки (`ssl/t1_trce.c`, только `-trace`/`SSL_trace()`) —
   в `ssl_ciphers_tbl[]` добавлены наборы `{0xC1,0x03}`…`{0xC1,0x06}`
   (`TLS1_RFC_GOSTR341112_256_WITH_*_MGM_*` из `tls1.h`), в
   `ssl_sigalg_tbl[]` — алгоритмы подписи RFC 9367 `0x0709`…`0x070F`
   (`gostr34102012_256a`…`gostr34102012_512c`, те же имена, что в стоковом
   `apps/lib/s_cb.c` и в TLS-SIGALG провайдера). Коды и имена заведены
   макросами `TLSEXT_SIGALG_gostr34102012_*` и `*_name` в
   `include/internal/tlssigalgs.h`, рядом с остальными; в стоке их не было,
   а `s_cb.c` (не изменяется) пишет коды числами. Без них трассировка
   печатала `UNKNOWN`. На рукопожатие таблицы не влияют. ГОСТ-группы
   `GC256A`…`GC512C`, наборы `{0xC1,0x00}`…`{0xC1,0x02}` и подписи TLS 1.2
   в стоке уже есть. Так же делал gost-engine в патче для OpenSSL 1.1.1
   (ветка `ossl_patched`, `openssl_111r.diff`); в его патчах для 3.x
   `t1_trce.c` не правится.
8. Схема подписи TLS 1.3 по кривой ключа (`ssl/t1_lib.c`,
   `util/perl/OpenSSL/paramnames.pm`). По RFC 9367, 5.2, у каждой кривой
   ГОСТ Р 34.10-2012 своя схема (`gostr34102012_256a`…`d`,
   `gostr34102012_512a`…`c`). libssl знает только тип ключа и брал первую
   схему этого типа, которую поддерживает собеседник: подписывал ключом
   кривой B под схемой `gostr34102012_256a`. Теперь `find_sig_alg()`
   спрашивает у провайдера имя схемы ключа — новый параметр ключа
   `OSSL_PKEY_PARAM_TLS_SIGALG` (`"tls-sigalg"`, `is_sigalg_of_key()`) — и
   пропускает схемы других кривых. Если собеседник не поддерживает схему
   кривой ключа, подписать нечем: сервер отвечает
   `no suitable signature algorithm`, клиент не посылает сертификат.
   Провайдеры без этого параметра не затронуты. Проверяются только свои
   подписи: схема собеседника с кривой его ключа не сравнивается. Правка
   взята из gost-engine (`patches/openssl-tls1.3-sigalg-of-key-4.0.patch`,
   коммит `437a4b7`), провайдер отвечает на параметр в
   `source/keymgmt/keymgmt.c` (`get_tls_sigalg()`; кривые RFC 4357
   отображены на схемы 2012, для ключей 2001 параметр не задаётся). В
   upstream этой проверки нет, в том числе в openssl/openssl#29303
   (GOST TLS 1.3, открыт).

**TLS 1.2 CTR_OMAC: почему стоковая схема (октябрь 2026).** Раньше наборы
`0xC1,0x00`/`0xC1,0x01` шли через составной AEAD-шифр `*-ctr-acpkm-omac`
(типы `SSL_*_CTR_ACPKM_OMAC`). На AEAD-пути стоковый `tls1_cipher()`
увеличивает номер записи до вызова `EVP_CTRL_TLSTREE`, поэтому ключ и IV
записи считались от N+1 на обеих сторонах: провайдер с провайдером
работал, а эталонный сервер (OpenSSL 1.1.1w + gost-engine) отвечал
`bad_record_mac`. Теперь наборы стоковые (`SSL_KUZNYECHIK`/`SSL_MAGMA` +
`SSL_*OMAC`), как у gost-engine и в PR #29921: MAC отдельно, шифрование
отдельно, `tls1_meth.c` не тронут. Что для этого изменено (коммит форка
`e390e5c`):
- `evp_enc.c` — трансляция `EVP_CTRL_TLSTREE` учитывает `arg` (пункт 2);
- `ssl_local.h`, `s3_lib.c`, `ssl_ciph.c` — убраны типы шифрования
  составной схемы, наборам возвращены стоковые типы; `magma-mac`/
  `kuznyechik-mac` включаются по ключевому дайджесту (пункт 3) вместо
  `EVP_MAC_fetch()` и обхода `is_mac_shaped`;
- `statem_clnt.c` (`ossl_gost18_cke_cipher_nid()`), `t1_enc.c`,
  `extensions_clnt.c`, `extensions_srvr.c` совпадают со стоком (спецобработка
  длины тега и исключения EtM для составного шифра больше не нужны);
- `digest.c` — только комментарий к `EVP_MD_CTRL_TLSTREE`.

Со стороны провайдера (`770c1ee`): TLSTREE и снятие MAC в `*-ctr-acpkm`,
MAC в форме «MAC как подпись» (`macs/mac_legacy.c`); TLS-режим
`cipher_omac.c` отключён через `#ifdef GOST_CIPHER_OMAC_TLS12`.

**Причина:** таблицы криптонаборов, алгоритмов подписи, групп и обработка
записей в libssl скомпилированы в бинарник и не входят в провайдерный API.
Провайдер может заявить поддерживаемые группы и алгоритмы подписи через
capability-таблицы (`source/tls.c`), но не может добавить криптонабор в
`s3_lib.c` или новый способ обработки TLS-записи. Без этих правок TLS с
ГОСТ-криптонаборами не работает, даже если сами примитивы
(Кузнечик/Магма/MGM/TLSTREE) реализованы в провайдере.

**Связи:** использует `NID_magma_mgm`/`NID_kuznyechik_mgm` из группы 3.

### 5. Поиск алгоритмов провайдера по имени (fetch)

**Файлы:**
- `crypto/evp/evp_enc.c`, `crypto/evp/digest.c`,
  `crypto/objects/obj_dat.c`, `include/crypto/objects.h` — фолбэк NID;
- `crypto/asn1/a_verify.c`, `crypto/asn1/x_algor.c` — проверка подписи,
  `AlgorithmIdentifier`;
- `crypto/x509/x509_set.c`, `crypto/x509/x509_vfy.c` — X.509, OCSP;
- `crypto/cms/cms_sd.c`, `crypto/cms/cms_lib.c`, `crypto/cms/cms_enc.c`,
  `apps/cms.c` — CMS;
- `ssl/statem/statem_clnt.c` — ClientKeyExchange TLS 1.2.

**Назначение:** замена легаси (pre-3.0) функций поиска дайджеста/шифра по
NID на провайдер-осведомлённые эквиваленты, находящие алгоритм по имени.

Составляющие:
1. **Перенос из master OpenSSL** (только в патчах 4.0.x: в ветку 4.0
   не перенесено, а в 4.1 уже входит, поэтому в `openssl-4.1.1.patch`
   этих правок нет; код дословный):
   - `e6c4b93` (openssl/openssl#30206) — `a_verify.c`, `cms_sd.c`:
     `EVP_MD_fetch()` вместо `EVP_get_digestbynid()`;
   - `297dcb9` (#30206) — `x_algor.c`, `cms_lib.c`: OID и имя дайджеста
     по `EVP_MD::type_name`, если у дайджеста провайдера нет NID;
   - `b9ab1f3` (#30888, openssl/openssl#30604) — `x509_set.c`,
     `x509_vfy.c` (`CertID` OCSP-ответа), `statem_clnt.c` (UKM в
     ClientKeyExchange TLS 1.2 для CNT_IMIT RFC 9189 и NULL-наборов);
   - `3f7640a` (#31409) — `cms_sd.c`, `x_algor.c`: исправление `e6c4b93`
     (ошибка подбора дайджеста не игнорируется), проверки в
     `X509_ALGOR_set_md()`;
   - `e3387d3` (#31512) — `cms_enc.c`: шифр содержимого, которого нет среди
     legacy-методов (`gost89`, Магма/Кузнечик), запрашивается
     `EVP_CIPHER_fetch()` по OID в точечной записи, при шифровании OID
     берётся по имени шифра; `apps/cms.c` передаёт шифр в
     `EVP_PKEY_CTRL_CIPHER`. Поэтому шифры провайдера зарегистрированы и
     под OID (`gost89` — `1.2.643.2.2.21`).
2. **Своё:** `set_legacy_nid()` (`evp_enc.c`/`digest.c`) — фолбэк
   `ossl_obj_sn2nid_builtin(name)` на случай, когда легаси-регистрация
   (`OBJ_NAME_get(..., OBJ_NAME_TYPE_CIPHER_METH/MD_METH)`) не находит
   алгоритм и у шифра/дайджеста провайдера иначе был бы NID 0. Новая
   внутренняя функция (`crypto/objects/obj_dat.c`,
   `include/crypto/objects.h`) ищет NID по короткому имени только во
   встроенной таблице объектов (ГОСТ-NID туда заводит группа 3; у каждого
   шифра и дайджеста провайдера среди имён есть такое короткое имя).
   Публичные `OBJ_sn2nid()`/`OBJ_txt2nid()` не годятся: при промахе по
   встроенной таблице они смотрят и объекты, добавленные во время работы,
   а перед этим вызывают `OPENSSL_init_crypto(OPENSSL_INIT_LOAD_CONFIG)` —
   любая выборка алгоритма даже в отдельном library context загружала бы
   конфиг в контекст по умолчанию (ловит `test_nodefltctx` OpenSSL). В
   upstream аналога нет: там NID 0 обходят в отдельных местах (`297dcb9`).

**Причина:** ГОСТ-алгоритмы в этом провайдере существуют только как
provider-only реализации, без legacy/ENGINE-регистрации. Легаси-код,
ищущий алгоритм в `OBJ_NAME`-таблице, их не видит. Результат — либо явная
ошибка (`Unknown PBE algorithm`, `cipher has no object identifier`,
`unknown cipher` при `cms -decrypt`), либо тихая порча несвязанной проверки
(`X509_V_ERR_CA_MD_TOO_WEAK`: код решает, что дайджест не найден, и
считает его «слабым»).

### 6. CMS для ключей, описываемых провайдером

**Файлы:** `crypto/cms/cms_prov.c` (новый, общий механизм),
`crypto/cms/cms_env.c`, `crypto/cms/cms_kari.c`, `crypto/cms/cms_enc.c`,
`crypto/cms/cms_lib.c`, `crypto/cms/cms_local.h`, `crypto/cms/build.info`,
`include/openssl/cms.h.in`.

**Назначение:** EnvelopedData/EncryptedData с ГОСТ-ключами и шифрами —
KTRI (`openssl cms -encrypt`), KARI (Р 50.1.112-2016 §6 / TK26CMS §6.1) и
шифры с имитовставкой в `unprotectedAttrs`. Эти правки **не содержат ни
одного ГОСТ-алгоритма, OID или правила**: libcrypto получает от провайдера
готовые ASN.1-структуры через параметры операций и раскладывает их по
полям CMS. Вся ГОСТ-специфика — в провайдере.

Составляющие (`cms_prov.c` — общий механизм, остальное — точки вызова):
1. **KTRI** (контекст `EVP_PKEY_encrypt/decrypt`, `cms_env.c`,
   `cms_RecipientInfo_ktri_encrypt()/_decrypt()`):
   - при шифровании, если провайдер объявил settable `cipher`, ему
     передаётся шифр содержимого (схема транспорта ключа может от него
     зависеть — Р 1323565.1.025-2019 §8.2.1, §8.4.1: KExp15 для
     Магмы/Кузнечика, RFC 4490 для остального);
   - если провайдер объявил gettable `algorithm-id`, `keyEncryptionAlgorithm`
     берётся из него; если он его не выставил — копируется алгоритм
     открытого ключа из сертификата получателя (RFC 4490 §10.1);
   - при расшифровании полученный `keyEncryptionAlgorithm` отдаётся в
     settable `algorithm-id` — провайдер сам выбирает схему и проверяет
     параметры (KEG).

   Реализация в провайдере — `asymciphers/a_cipher.c`. Для ключей, не
   объявляющих эти параметры (встроенные RSA и т.п.), поведение не
   меняется.
2. **KARI** (контекст `EVP_PKEY_derive`, `cms_kari.c`, `cms_env.c`): ключи
   без встроенной CMS-поддержки, чей контекст объявляет gettable
   `algorithm-id`, обслуживает общий код:
   - при шифровании контексту передаётся шифр содержимого (settable
     `cipher`, как в KTRI; `ossl_cms_prov_kari_set_cipher()`): схема
     согласования может от него зависеть;
   - `keyEncryptionAlgorithm` — из `algorithm-id` провайдера. Шифр обёртки
     (`EVP_CIPHER_fetch()` + `EVP_CIPHER_asn1_to_param()`) — сам
     `keyEncryptionAlgorithm`, если его OID называет шифр в режиме WRAP
     (Р 1323565.1.025-2019 §8.4.1: `*-wrap-kexp15` с
     `GostR3410-12-KEG-Parameters`), иначе вложенный в его параметры
     `KeyWrapAlgorithm` (как в RFC 5753);
   - при расшифровании полученный `keyEncryptionAlgorithm` отдаётся в
     settable `algorithm-id`, если контекст его объявил, — провайдер
     проверяет параметры (KEG);
   - `ukm` — из `kdf-ukm` провайдера (провайдер генерирует его, если не
     задан), при расшифровании — обратно в `kdf-ukm`; шифру обёртки `ukm`
     передаётся, если тот объявил settable `ukm`;
   - открытый ключ отправителя в `originatorKey` кодируется/разбирается как
     `SubjectPublicKeyInfo` (структуры совпадают).

   Реализация в провайдере — `exchange/keyexch.c`: TK26CMS §6.1
   (`id-tc26-agreement-gost-3410-12-*` + `id-Gost28147-89-CryptoPro-KeyWrap`,
   UKM 8 байт, `ciphers/keywrap.c`) и, при содержимом Магмой/Кузнечиком,
   Р 1323565.1.025-2019 §8.4.1 (KEG + `*-wrap-kexp15`, UKM 32 байта,
   `ciphers/kexp15.c`). Проверено эталонами А.7.1/А.7.2 того же документа.

   Изменения API (`cms_env.c`, `cms_kari.c`, `cms.h.in`):
   - флаг `CMS_KEY_AGREE` (`0x1000000`; `0x800000` в master и 4.1 занят
     `CMS_VERIFY_PARTIAL`) для `CMS_add1_recipient()` — принудительно
     `KeyAgreeRecipientInfo`: `ossl_cms_pkey_get_ri_type()` для ключей ГОСТ
     выбирает KTRI, и менять это нельзя — сломается `CMS_encrypt()`;
   - `CMS_add1_recipient(cms, recip, originatorPrivKey, NULL, flags)` —
     статический ключ отправителя без сертификата, открытый ключ
     передаётся в `originatorKey` (Р 50.1.112-2016 требует статическую,
     заранее распределённую пару). В стоковом коде этот вызов — ошибка;
   - при расшифровании (`ossl_cms_pkey_is_ri_type_supported()` в
     `cms_env.c`) такой ключ подходит и для `KeyAgreeRecipientInfo`, хотя
     его тип по умолчанию другой (`ossl_cms_prov_pkey_kari_supported()` в
     `cms_prov.c` — тот же признак: `algorithm-id` у контекста derive).
     Стоковый код пропускает таких получателей, и `CMS_decrypt()` выдаёт
     `no matching recipient`. В upstream не исправлено (тот же вопрос для
     X25519/X448 — openssl/openssl#22388, открыт). Вызывается только при
     расшифровании; выбор типа при шифровании не меняется.

   Новых экспортируемых функций нет, `libcrypto.num` не меняется.
3. **Шифры с имитовставкой** (`EVP_CIPH_FLAG_CIPHER_WITH_MAC`,
   `cms_enc.c`/`cms_lib.c`): для EncryptedData — та же передача
   `unprotectedAttrs` шифру (`EVP_CTRL_PROCESS_UNPROTECTED`, группа 1), что
   стоковый код уже делает для EnvelopedData. Флага AEAD у ГОСТ-шифров
   `*-ctracpkm-omac` нет, поэтому стоковые проверки AEAD (`cms_enc.c`,
   `cms_smime.c`) сами выбирают для них EnvelopedData/EncryptedData, а не
   AuthEnvelopedData. Атрибут `content-mac` (Р 1323565.1.025-2019 §13.4)
   пишет и читает провайдер (`ciphers/cipher_omac.c`).
   Направление в `ossl_cms_EncryptedData_init_bio()` определяется до
   вызова `ossl_cms_EncryptedContent_init_bio()`: при шифровании с ключом
   та обнуляет `ec->cipher`, и проверка `cipher == NULL` после неё
   принимала шифрование за расшифрование — MAC запрашивался сразу после
   init, до данных, и EncryptedData с OMAC не создавался вовсе
   (исправлено 2026-12-09 во всех трёх патчах; тест — «EncryptedData made
   by the provider» в `tests/test_cms_r025.c`).

   *История:* пока TLS 1.2 шёл через составной шифр, у него был флаг AEAD
   (нужный только тому TLS-пути), и патч добавлял
   `ossl_cms_cipher_is_aead()` (`cms_local.h`, 3 места в `cms_enc.c`, 1 в
   `cms_smime.c`), исключавшую шифры с имитовставкой из AEAD. После
   перехода TLS 1.2 на стоковую схему функция стала лишней правкой стока и
   удалена (коммит форка `e390e5c`); `cms_smime.c` совпадает со стоком.

**Причина:** стоковый libcrypto заполняет `keyEncryptionAlgorithm`,
`originatorKey` и шифр обёртки только для встроенных типов ключей
(RSA/EC/DH, `cms_rsa.c`/`cms_ec.c`/`cms_dh.c`), а для ключей только из
провайдера оставляет их пустыми (`illegal zero content` при кодировании).
Общего провайдерного интерфейса для этого в OpenSSL нет — патч вводит его
на штатных именах параметров (`algorithm-id`, `cipher`, `kdf-ukm`, `ukm`).

**Связи:** трансляция `EVP_CTRL_PROCESS_UNPROTECTED` — группа 1, флаг
`EVP_CIPH_FLAG_CIPHER_WITH_MAC` у провайдерных шифров — группа 2, поиск
шифра содержимого по OID — группа 5. OID из группы 3 нужны провайдеру, а не
этим правкам.

### 7. Подпись CMS и PKCS#7 ключами провайдера

**Файлы:** `crypto/asn1/x_algor.c`, `include/crypto/asn1.h`,
`crypto/cms/cms_sd.c`, `crypto/pkcs7/pk7_lib.c`, `crypto/pkcs7/pk7_doit.c`,
`util/perl/OpenSSL/paramnames.pm`.

**Назначение:** `SignerInfo` CMS и PKCS#7 (`openssl cms -sign`,
`openssl smime -sign`, штампы времени `openssl ts -reply`) с ключами,
описываемыми провайдером, и `signatureAlgorithm`, который задаёт сам
провайдер. ГОСТ-алгоритмов и OID эти правки не содержат.

Составляющие:
1. Новый параметр ключа `cms-signature-algorithm-id`
   (`OSSL_PKEY_PARAM_CMS_SIGNATURE_ALGORITHM_ID`, `paramnames.pm`; octet
   string — DER `AlgorithmIdentifier`), по образцу штатного `ri-type`.
   Если ключ провайдера его отдаёт, он записывается в `signatureAlgorithm`
   (PKCS#7: `digestEncryptionAlgorithm`) как есть; если нет — стоковое
   поведение. Общая часть — `ossl_x509_algor_from_pkey_param()`
   (`x_algor.c`, `include/crypto/asn1.h`).
2. `cms_sd.c` (`cms_sd_asn1_ctrl()`) — для ключей без `ameth` параметр
   запрашивается до стокового `cms_generic_sign()` (который выбирает
   `OBJ_find_sigid_by_algs()`, т.е. `signwithdigest`-OID).
3. `pk7_lib.c`:
   - `PKCS7_SIGNER_INFO_set()` — стоковый код подписывает только ключами
     EC/DSA/RSA и ENGINE (`signing not supported for this key type`; то же
     для ML-DSA/SLH-DSA — openssl/openssl#27339, открыт). Для ключа без
     `ameth` берётся `cms-signature-algorithm-id`, иначе алгоритм ищется
     как для EC/DSA (`OBJ_find_sigid_by_algs()`, NID типа ключа — по его
     имени, как в стоковом `cms_generic_sign()`);
   - `PKCS7_add_signature()` — дайджест по умолчанию для ключа
     (`EVP_PKEY_get_default_digest_nid()`) при промахе
     `EVP_get_digestbynid()` запрашивается через `EVP_MD_fetch()`.
4. `pk7_doit.c` (`PKCS7_SIGNER_INFO_sign()`) — дайджест нужен только по
   имени: оно берётся из OID без `EVP_get_digestbyobj()`.

Провайдер (`keymgmt/keymgmt.c`) отдаёт для ключей ГОСТ Р 34.10
`{OID алгоритма ключа, NULL}` — TK26CMS §5, примеры В.3/В.4, как в
gost-engine (`ASN1_PKEY_CTRL_CMS_SIGN`/`_PKCS7_SIGN`). В сертификатах
(`OSSL_SIGNATURE_PARAM_ALGORITHM_ID`, `signature/signature.c`) остаётся
`id-tc26-signwithdigest-gost3410-2012-*`. Проверка подписи от
`signatureAlgorithm` не зависит: принимаются оба вида.

**Причина:** стоковые CMS и PKCS#7 выбирают `signatureAlgorithm` только по
своим таблицам; провайдерного интерфейса для этого нет, а PKCS#7 ключами
провайдера не подписывает вовсе.

### 8. Штампы времени (TSP)

**Файлы:** `crypto/ts/ts_conf.c`, `crypto/ts/ts_rsp_sign.c`, `apps/ts.c`.

**Назначение:** `openssl ts -reply` (RFC 3161) с ГОСТ-дайджестами в
конфиге TSA. Подпись ответа (PKCS#7) обеспечивает группа 7.

Составляющие:
1. `ts_conf.c` — `digests`, `signer_digest`, `ess_cert_id_alg` из конфига
   TSA ищутся `EVP_get_digestbyname()`, а при промахе запрашиваются
   `EVP_MD_fetch()` в library context `TS_RESP_CTX`. Без этого
   `digests = md_gost12_512` даёт `ts_CONF_invalid ... digests`. В upstream
   не исправлено (openssl/openssl#30029, открыт).
2. `ts_rsp_sign.c` — `TS_RESP_CTX` держит собственные ссылки на дайджесты
   (`EVP_MD_up_ref()` в `TS_RESP_CTX_set_signer_digest()`, `_add_md()`,
   `_set_ess_cert_id_digest()`, `EVP_MD_free()` в `TS_RESP_CTX_free()`).
   Стоковый код хранит указатели без ссылок, поэтому полученный через fetch
   дайджест нельзя было ни передать (утечка), ни освободить. Для
   встроенных (статических) дайджестов up_ref/free ничего не делают;
   вызывающий по-прежнему может освободить свой дайджест после передачи.
3. `apps/ts.c` — `sha256` по умолчанию подставляется только для `-query`.
   Стоковый код подставлял его и для `-reply`, из-за чего `signer_digest`
   из конфига не применялся никогда, вопреки `openssl-ts(1)`. Если нет ни
   `-<digest>`, ни `signer_digest`, ответ по-прежнему подписывается
   SHA-256.

**Причина:** TS ищет дайджесты только в `OBJ_NAME`-таблице.

### 9. Вызовы функций через указатель другого типа

**Файлы:** `crypto/bio/ossl_core_bio.c`, `include/internal/bio.h`,
`include/openssl/pem.h`.

**Назначение:** убрать два места, где OpenSSL вызывает функцию через
указатель несовместимого типа. Это неопределённое поведение, его ловит
clang `-fsanitize=function` (входит в `-fsanitize=undefined` с clang 17).

1. `ossl_core_bio_ctrl()` (функция ядра `OSSL_FUNC_BIO_CTRL` в таблице
   `provider_core.c`) возвращала `long`, а тип в `core_dispatch.h` —
   `int (*)(OSSL_CORE_BIO *, int, long, void *)`. Провайдер вызывал её
   как функцию, возвращающую `int`. Теперь она возвращает `int` (явное
   приведение результата `BIO_ctrl()`); значение, которое видит
   провайдер, не меняется. В upstream открыт PR с тем же решением
   (openssl/openssl#18584, с 2022 года).
2. `IMPLEMENT_PEM_write[_cb]_{bio,fp}` передавали `i2d_<тип>` в
   `PEM_ASN1_write[_bio]()` через приведение к `i2d_of_void *`. Теперь
   макрос объявляет статическую функцию нужного типа
   `int (const void *, unsigned char **)`, которая вызывает `i2d_<тип>`.
   Затронуты все `PEM_write_bio_*`/`PEM_write_*` (сертификаты, запросы,
   CRL, PKCS#7 и т. д.). Чтение (`PEM_read_*`) в 4.1 исправлено в
   upstream; в 4.0.x его этот патч не меняет. В upstream аналогичный PR
   (openssl/openssl#31641) закрыт без слияния: проверка
   `-fsanitize=function` в OpenSSL отключена флагом компилятора
   (openssl/openssl#31837).

**Причина:** с этими правками провайдер и его тесты не вызывают такие
места при проверке `-fsanitize=function`. Остальные такие вызовы в
OpenSSL (методы расширений X.509v3, освобождение стеков, декодированных
как SEQUENCE OF, `MD5_Update` провайдера `default`) правкой не
устраняются; в CI OpenSSL собирается с `-fno-sanitize=function`
(`.github/build-openssl.sh`).

## Файлы → группы

Таблица — для патчей 4.0.x. В `openssl-4.1.1.patch` нет `apps/cms.c`,
`crypto/asn1/a_verify.c`, `crypto/x509/x509_set.c`,
`crypto/x509/x509_vfy.c`, `ssl/statem/statem_clnt.c` (бэкпорты группы 5
уже в 4.1), а также `crypto/objects/obj_dat.h` и
`include/openssl/obj_mac.h` (генерируются при сборке).

| Файл | Группы |
|---|---|
| `apps/cms.c` | 5 |
| `apps/ts.c` | 8 |
| `crypto/asn1/a_verify.c` | 5 |
| `crypto/asn1/x_algor.c` | 5, 7 |
| `crypto/bio/ossl_core_bio.c` | 9 |
| `crypto/cms/build.info` | 6 |
| `crypto/cms/cms_enc.c` | 5, 6 |
| `crypto/cms/cms_env.c` | 6 |
| `crypto/cms/cms_kari.c` | 6 |
| `crypto/cms/cms_lib.c` | 5, 6 |
| `crypto/cms/cms_local.h` | 6 |
| `crypto/cms/cms_prov.c` | 6 |
| `crypto/cms/cms_sd.c` | 5, 7 |
| `crypto/evp/ctrl_params_translate.c` | 4 |
| `crypto/evp/digest.c` | 4, 5 |
| `crypto/evp/evp_enc.c` | 1, 2, 4, 5 |
| `crypto/evp/evp_lib.c` | 2 |
| `crypto/objects/obj_compat.h` | 3 |
| `crypto/objects/obj_dat.c` | 5 |
| `crypto/objects/obj_dat.h` | 3 |
| `crypto/objects/obj_mac.num` | 3 |
| `crypto/objects/objects.txt` | 3 |
| `crypto/pkcs12/p12_decr.c` | 2 |
| `crypto/pkcs7/pk7_doit.c` | 7 |
| `crypto/pkcs7/pk7_lib.c` | 7 |
| `crypto/provider_core.c` | 0 |
| `crypto/ts/ts_conf.c` | 8 |
| `crypto/ts/ts_rsp_sign.c` | 8 |
| `crypto/x509/x509_set.c` | 5 |
| `crypto/x509/x509_vfy.c` | 5 |
| `fuzz/oids.txt` | 3 |
| `include/crypto/asn1.h` | 7 |
| `include/crypto/objects.h` | 5 |
| `include/internal/bio.h` | 9 |
| `include/internal/tlssigalgs.h` | 4 |
| `include/openssl/cms.h.in` | 6 |
| `include/openssl/evp.h` | 4 |
| `include/openssl/obj_mac.h` | 3 |
| `include/openssl/opensslv.h.in` | 0 |
| `include/openssl/pem.h` | 9 |
| `include/openssl/tls1.h` | 4 |
| `ssl/record/methods/recmethod_local.h` | 4 |
| `ssl/record/methods/tls13_meth.c` | 4 |
| `ssl/record/methods/tls_common.c` | 4 |
| `ssl/record/rec_layer_s3.c` | 4 |
| `ssl/s3_lib.c` | 4 |
| `ssl/ssl_ciph.c` | 4 |
| `ssl/ssl_local.h` | 4 |
| `ssl/statem/statem_clnt.c` | 5 |
| `ssl/statem/statem_lib.c` | 4 |
| `ssl/statem/statem_srvr.c` | 4 |
| `ssl/t1_lib.c` | 4 |
| `ssl/t1_trce.c` | 4 |
| `ssl/tls13_enc.c` | 4 |
| `util/perl/OpenSSL/paramnames.pm` | 0, 1, 2, 4, 7 |
