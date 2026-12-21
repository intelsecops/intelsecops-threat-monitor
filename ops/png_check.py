"""SEC-006 — validação completa de PNG para o pacote público, só com a biblioteca padrão.

Sem dependência externa: não há biblioteca opcional cuja ausência possa transformar uma
reprovação em aprovação. Tudo o que não for reconhecido é reprovado.

Limites (verificados ANTES de descomprimir qualquer dado):
- arquivo: até MAX_BYTES (512 KiB), lido com O_NOFOLLOW;
- largura e altura: 1..MAX_SIDE (2048) cada;
- pixels: até MAX_PIXELS (4.194.304 = 2048²);
- memória da imagem descomprimida: até MAX_RAW_BYTES (16 MiB + 1 byte de filtro por linha),
  calculada a partir do IHDR; a descompressão usa max_length, então um fluxo que exceda o
  tamanho esperado é interrompido sem alocar além do limite.

Estrutura:
- assinatura de 8 bytes;
- cada bloco com comprimento ≤ 2^31−1 e dentro do arquivo, tipo com 4 letras ASCII e CRC-32 correto;
- só os blocos ALLOWED_CHUNKS; metadados (tEXt, iTXt, zTXt, eXIf, tIME, iCCP...) e blocos
  desconhecidos são reprovados, inclusive os "auxiliares" que um decodificador comum ignoraria;
- IHDR primeiro, com 13 bytes, combinação válida de profundidade e tipo de cor, compressão 0,
  filtro 0 e sem entrelaçamento (Adam7 não é aceito);
- ordem: gAMA/sRGB antes de PLTE e de IDAT; PLTE obrigatório no tipo 3, proibido nos tipos 0 e 4,
  antes de IDAT; tRNS depois de PLTE e antes de IDAT, proibido nos tipos 4 e 6; IDAT contíguos;
  nenhum bloco repetido além de IDAT;
- IEND presente, vazio, último, e nenhum byte depois dele (arquivo truncado ou com sobra reprova).

Decodificação:
- os IDAT concatenados formam um fluxo zlib completo (cabeçalho, deflate e Adler-32 verificados
  pelo zlib), sem bytes sobrando, com exatamente altura × (1 + bytes por linha) bytes;
- cada linha começa com tipo de filtro 0–4;
- tipo 3 (paleta): as linhas são reconstruídas (desfiltradas) e cada índice precisa existir na
  paleta. Nos demais tipos, qualquer byte reconstruído é um valor de amostra válido, então a
  reconstrução não pode falhar: fluxo íntegro + tamanho exato + filtros válidos já equivalem à
  decodificação completa.
"""
import os
import struct
import zlib

SIGNATURE = b"\x89PNG\r\n\x1a\n"
MAX_BYTES = 512 * 1024
MAX_SIDE = 2048
MAX_PIXELS = MAX_SIDE * MAX_SIDE
MAX_RAW_BYTES = MAX_PIXELS * 4 + MAX_SIDE  # pior caso aceito: RGBA 8 bits + 1 byte de filtro por linha
MAX_CHUNK_LEN = 2 ** 31 - 1
ALLOWED_CHUNKS = {b"IHDR", b"PLTE", b"tRNS", b"gAMA", b"sRGB", b"IDAT", b"IEND"}
VALID_DEPTHS = {0: {1, 2, 4, 8, 16}, 2: {8, 16}, 3: {1, 2, 4, 8}, 4: {8, 16}, 6: {8, 16}}
CHANNELS = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}


class PNGError(ValueError):
    pass


def read_file_nofollow(path, limit=MAX_BYTES):
    """Lê sem seguir link simbólico e sem ler além do limite."""
    st = os.lstat(path)
    if not os.path.isfile(path) or os.path.islink(path):
        raise PNGError("não é um arquivo regular (link simbólico ou especial)")
    if st.st_size > limit:
        raise PNGError(f"arquivo com {st.st_size} bytes, acima do limite de {limit} bytes (512 KiB)")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    try:
        data = os.read(fd, limit + 1)
    finally:
        os.close(fd)
    if len(data) > limit:
        raise PNGError("arquivo acima do limite de 512 KiB")
    return data


def _paeth(a, b, c):
    p = a + b - c
    pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
    if pa <= pb and pa <= pc:
        return a
    return b if pb <= pc else c


def _unfilter_rows(raw, height, stride, bpp):
    prev = bytearray(stride)
    pos = 0
    for _ in range(height):
        ft = raw[pos]
        line = bytearray(raw[pos + 1:pos + 1 + stride])
        pos += 1 + stride
        if ft == 1:
            for i in range(bpp, stride):
                line[i] = (line[i] + line[i - bpp]) & 255
        elif ft == 2:
            for i in range(stride):
                line[i] = (line[i] + prev[i]) & 255
        elif ft == 3:
            for i in range(stride):
                left = line[i - bpp] if i >= bpp else 0
                line[i] = (line[i] + ((left + prev[i]) >> 1)) & 255
        elif ft == 4:
            for i in range(stride):
                left = line[i - bpp] if i >= bpp else 0
                ul = prev[i - bpp] if i >= bpp else 0
                line[i] = (line[i] + _paeth(left, prev[i], ul)) & 255
        yield line
        prev = line


def validate_png_bytes(data):
    """Valida o PNG inteiro. Devolve um dicionário com as características; levanta PNGError."""
    if len(data) > MAX_BYTES:
        raise PNGError("arquivo acima do limite de 512 KiB")
    if not data.startswith(SIGNATURE):
        raise PNGError("assinatura PNG ausente ou inválida")
    pos, seen, idat, ihdr, plte_len = 8, [], [], None, None
    idat_closed = False
    while True:
        if pos == len(data):
            raise PNGError("arquivo truncado: termina sem o bloco IEND")
        if pos + 8 > len(data):
            raise PNGError("arquivo truncado: cabeçalho de bloco incompleto")
        length = struct.unpack(">I", data[pos:pos + 4])[0]
        kind = data[pos + 4:pos + 8]
        if length > MAX_CHUNK_LEN:
            raise PNGError("comprimento de bloco acima de 2^31−1")
        if not all(65 <= c <= 90 or 97 <= c <= 122 for c in kind):
            raise PNGError("tipo de bloco inválido (não é ASCII alfabético)")
        name = kind.decode("ascii")
        end = pos + 8 + length + 4
        if end > len(data):
            raise PNGError(f"arquivo truncado: bloco {name} ultrapassa o fim do arquivo")
        body = data[pos + 8:pos + 8 + length]
        crc = struct.unpack(">I", data[end - 4:end])[0]
        if zlib.crc32(kind + body) & 0xFFFFFFFF != crc:
            raise PNGError(f"CRC incorreto no bloco {name} (bloco corrompido)")
        if kind not in ALLOWED_CHUNKS:
            if kind in (b"tEXt", b"iTXt", b"zTXt", b"eXIf", b"tIME", b"iCCP"):
                raise PNGError(f"metadado proibido ({name})")
            raise PNGError(f"bloco não permitido ({name})")
        if not seen and kind != b"IHDR":
            raise PNGError("o primeiro bloco não é IHDR")
        if kind != b"IDAT" and kind in seen:
            raise PNGError(f"bloco {name} repetido")
        if kind == b"IDAT":
            if idat_closed:
                raise PNGError("blocos IDAT não contíguos")
            idat.append(body)
        elif idat:
            idat_closed = True
        if kind == b"IHDR":
            if length != 13:
                raise PNGError("IHDR com tamanho diferente de 13 bytes")
            w, h, depth, ctype, comp, filt, inter = struct.unpack(">IIBBBBB", body)
            if not (1 <= w <= MAX_SIDE and 1 <= h <= MAX_SIDE):
                raise PNGError(f"dimensões {w}×{h} fora do limite (1..{MAX_SIDE} por lado)")
            if w * h > MAX_PIXELS:
                raise PNGError(f"{w * h} pixels, acima do limite de {MAX_PIXELS}")
            if ctype not in VALID_DEPTHS or depth not in VALID_DEPTHS[ctype]:
                raise PNGError(f"combinação inválida de tipo de cor {ctype} e profundidade {depth}")
            if comp != 0 or filt != 0:
                raise PNGError("método de compressão ou de filtro desconhecido")
            if inter != 0:
                raise PNGError("imagem entrelaçada (Adam7) não aceita")
            ihdr = (w, h, depth, ctype)
        elif kind in (b"gAMA", b"sRGB"):
            if b"PLTE" in seen or idat:
                raise PNGError(f"{name} fora de ordem (deve vir antes de PLTE e IDAT)")
            if (kind == b"gAMA" and length != 4) or (kind == b"sRGB" and (length != 1 or body[0] > 3)):
                raise PNGError(f"{name} malformado")
        elif kind == b"PLTE":
            if idat:
                raise PNGError("PLTE depois de IDAT")
            if ihdr[3] in (0, 4):
                raise PNGError("PLTE proibido para este tipo de cor")
            if length == 0 or length % 3 or length // 3 > (1 << min(ihdr[2], 8)):
                raise PNGError("PLTE com tamanho inválido")
            plte_len = length // 3
        elif kind == b"tRNS":
            if idat:
                raise PNGError("tRNS depois de IDAT")
            ct = ihdr[3]
            if ct in (4, 6):
                raise PNGError("tRNS proibido para imagem com canal alfa")
            if ct == 3 and (plte_len is None or length > plte_len):
                raise PNGError("tRNS inválido para a paleta")
            if (ct == 0 and length != 2) or (ct == 2 and length != 6):
                raise PNGError("tRNS malformado")
        elif kind == b"IEND":
            if length != 0:
                raise PNGError("IEND não vazio")
            if end != len(data):
                raise PNGError(f"{len(data) - end} byte(s) depois do IEND (conteúdo inesperado)")
            break
        seen.append(kind)
        pos = end
    if not idat:
        raise PNGError("nenhum bloco IDAT")
    w, h, depth, ctype = ihdr
    if ctype == 3 and plte_len is None:
        raise PNGError("tipo de cor 3 sem PLTE")
    bits_px = depth * CHANNELS[ctype]
    stride = (w * bits_px + 7) // 8
    expected = h * (1 + stride)
    if expected > MAX_RAW_BYTES:
        raise PNGError("imagem descomprimida acima do limite de memória")
    d = zlib.decompressobj()
    try:
        raw = d.decompress(b"".join(idat), expected)
        if d.unconsumed_tail:
            raise PNGError("dados de imagem maiores que o esperado pelo IHDR")
        raw += d.flush()
    except zlib.error as e:
        raise PNGError(f"fluxo zlib corrompido ({e})") from None
    if not d.eof:
        raise PNGError("fluxo zlib incompleto (dados de imagem truncados)")
    if d.unused_data:
        raise PNGError("bytes sobrando depois do fluxo zlib")
    if len(raw) != expected:
        raise PNGError(f"dados de imagem com {len(raw)} bytes; esperado {expected}")
    for row in range(h):
        if raw[row * (1 + stride)] > 4:
            raise PNGError(f"tipo de filtro inválido na linha {row}")
    if ctype == 3:
        bpp = max(1, bits_px // 8)
        per = 8 // depth if depth < 8 else 1
        mask = (1 << depth) - 1
        for line in _unfilter_rows(raw, h, stride, bpp):
            for x in range(w):
                if depth == 8:
                    idx = line[x]
                else:
                    byte = line[x // per]
                    idx = (byte >> (8 - depth * (x % per + 1))) & mask
                if idx >= plte_len:
                    raise PNGError("índice de cor fora da paleta")
    return {"width": w, "height": h, "bit_depth": depth, "color_type": ctype}


def validate_png_file(path):
    return validate_png_bytes(read_file_nofollow(path))
