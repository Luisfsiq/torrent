# Fluxo

Cliente BitTorrent para Windows de 64 bits, com interface em português. A interface, as configurações e o histórico ficam no computador. As transferências usam os pares e rastreadores do torrent.

## Como usar

1. Abra `dist\Fluxo.exe` com um duplo clique. O executável inclui as dependências.
2. Clique em **Arquivo .torrent**, arraste os arquivos para a janela ou cole um **Link magnet**.
3. Acompanhe o progresso e a velocidade. Use **Pausar** e **Retomar** para controlar cada transferência. Selecionar **Remover** retira a transferência da lista e preserva os arquivos no disco.

Cada torrent usa uma subpasta dentro de `Downloads\Fluxo` por padrão. Use **Configurações** para escolher a pasta dos próximos downloads. Use **Abrir pasta** para localizar os arquivos da transferência selecionada. O Fluxo salva o progresso em `%LOCALAPPDATA%\Fluxo` e retoma as transferências ativas ao reabrir. As transferências concluídas continuam compartilhando enquanto estão ativas.

## Velocidade e conexões

O motor usa libtorrent nativo, TCP e µTP, com descoberta de pares por DHT e PEX quando o torrent permite. O Fluxo inicia sem limite de download e permite ajustar o limite de upload e o número global de conexões. A taxa de transferência depende dos pares disponíveis, da conexão e do disco.

A porta solicitada é `49161` por padrão. A barra inferior mostra a porta de escuta efetiva. O mapeamento automático pelo roteador é opcional e pode ser habilitado nas configurações.

## Executar a partir do código

No PowerShell, com Python 3.13 de 64 bits instalado:

```powershell
py -3.13 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe flux.py
```

Para gerar o executável:

```powershell
.\.venv\Scripts\python.exe -m pip install PyInstaller==6.22.3
.\.venv\Scripts\python.exe -m PyInstaller --noconfirm --onefile --windowed --noupx --name Fluxo --icon fluxo.ico flux.py
```

Motor de transferências: [libtorrent](https://libtorrent.org/). Interface: [PySide6](https://doc.qt.io/qtforpython-6/).
