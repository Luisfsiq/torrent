# Fluxo

Cliente BitTorrent para Windows de 64 bits, com interface em português. A interface, as configurações e o histórico ficam no computador. As transferências usam os pares e rastreadores do torrent.

## Como usar

1. Abra `dist\Fluxo.exe` com um duplo clique. O executável inclui as dependências.
2. Clique em **Arquivo .torrent**, arraste os arquivos para a janela ou cole um **Link magnet**.
3. Acompanhe o progresso e a velocidade. Use **Pausar** e **Retomar** para controlar cada transferência. Selecionar **Remover** retira a transferência da lista e preserva os arquivos no disco.

Cada torrent usa uma subpasta dentro de `Downloads\Fluxo` por padrão. Use **Configurações** para escolher a pasta dos próximos downloads. Use **Abrir pasta** para localizar os arquivos da transferência selecionada. O Fluxo salva o progresso em `%LOCALAPPDATA%\Fluxo` e retoma as transferências ativas ao reabrir. As transferências concluídas continuam compartilhando enquanto estão ativas.

## Velocidade e conexões

O Fluxo baixa sem limite de velocidade. O limite de conexões é compartilhado entre os torrents e começa em 320. Uma única transferência pode usar as conexões disponíveis, inclusive ao retomar um download antigo. Perto do limite, o libtorrent pode renovar até 4% dos pares a cada 90 segundos. As filas de pedidos e de gravação têm mais espaço para acomodar conexões rápidas e pequenas pausas do disco.

O motor usa TCP e µTP e descobre pares por DHT e PEX quando o torrent permite. Se o download parar ou ficar abaixo da metade da média recente por 20 segundos e não houver novos pares para tentar, o Fluxo solicita uma busca extra por DHT. Essa busca só ocorre em torrents públicos com metadados e DHT habilitada, com intervalo mínimo de cinco minutos por transferência.

### Como avaliar as oscilações

- Compare a taxa atual em **Download** com a média no gráfico. A média usa até 60 amostras, uma por segundo. O tempo restante usa uma média ponderada por transferência para reduzir saltos na estimativa.
- Passe o mouse sobre **Pares** na linha do torrent para ver quantos pares conectados têm o arquivo completo. Se apenas um torrent estiver lento, compare com outro bem compartilhado.
- Se o upload estiver saturado, teste em **Configurações** um limite de 80% da velocidade de envio medida sem transferências. Para 20 Mbps de upload, experimente 1.950 KiB/s. Compare a média por alguns minutos e ajuste conforme o resultado.
- Comece com o limite padrão de conexões. Se o roteador ficar instável, teste um limite menor. Mais conexões não garantem mais velocidade.

A porta solicitada é `49161` por padrão. A barra inferior mostra a porta de escuta efetiva. O mapeamento automático pelo roteador é opcional e pode ser habilitado nas configurações.

## Executar a partir do código

No PowerShell, com Python 3.13 de 64 bits instalado:

```powershell
py -3.13 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe flux.py
```

Para executar os testes locais, use `.\.venv\Scripts\python.exe -m unittest -v`.

Para gerar o executável:

```powershell
.\.venv\Scripts\python.exe -m pip install PyInstaller==6.22.3
.\.venv\Scripts\python.exe -m PyInstaller --noconfirm --onefile --windowed --noupx --name Fluxo --icon fluxo.ico flux.py
```

Motor de transferências: [libtorrent](https://libtorrent.org/). Interface: [PySide6](https://doc.qt.io/qtforpython-6/).
