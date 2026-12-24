# Fluxo

Cliente BitTorrent para Windows de 64 bits, com interface em português. A interface, as configurações e o histórico ficam no computador. As transferências usam os pares e rastreadores do torrent.

## Como usar

1. Abra `dist\Fluxo.exe` com um duplo clique. O executável inclui as dependências.
2. Clique em **Arquivo .torrent**, arraste os arquivos para a janela ou cole um **Link magnet**.
3. Acompanhe o progresso e a velocidade. Use **Pausar** e **Retomar** para controlar cada transferência. Selecionar **Remover** retira a transferência da lista e preserva os arquivos no disco.

Cada torrent usa uma subpasta dentro de `Downloads\Fluxo` por padrão. Use **Configurações** para escolher a pasta dos próximos downloads. Use **Abrir pasta** para localizar os arquivos da transferência selecionada. O Fluxo salva o progresso em `%LOCALAPPDATA%\Fluxo` e retoma as transferências ativas ao reabrir.

## Segurança

Em **Configurações → Segurança**, as duas opções de arquivos vêm ativadas. Elas também se aplicam às transferências antigas quando o Fluxo reconhece a conclusão pela primeira vez.

- **Avisos de arquivos** destacam o nome em amarelo quando os metadados indicam extensões de risco ou nomes suspeitos. Passe o mouse sobre o nome para ver exemplos. O Fluxo pede confirmação antes de abrir a pasta da transferência. A lista de extensões é parcial e não examina o conteúdo de arquivos compactados.
- **Microsoft Defender** verifica uma pasta de cada vez, após a gravação do download. A coluna **Defender** mostra o andamento. **Concluída** também pode significar que o antivírus já tratou uma ameaça. **Atenção** indica falha ou ação necessária. Consulte **Segurança do Windows → Proteção contra vírus e ameaças → Histórico de proteção**. Para repetir a verificação, clique duas vezes no resultado. A ausência de alertas não garante a segurança do conteúdo.
A verificação de caminhos está sempre ativa. O Fluxo examina os nomes originais e os destinos no Windows. Recusa componentes como `..`, caminhos absolutos, nomes reservados, fluxos alternativos, links simbólicos, junções e arquivos com vários links físicos. Para links magnet, primeiro confere o nome informado e busca os metadados com o download de conteúdo desativado. Só libera o conteúdo após validar os caminhos. Também confere os metadados ao restaurar a fila.

### Rede

- **Desativar descoberta de pares por DHT, PEX e LSD** substitui o antigo modo de privacidade e preserva a escolha anterior. Também reduz a identificação do cliente e desativa o mapeamento automático de portas. Links sem rastreadores podem ficar sem pares. **Seu IP continua visível aos pares.**
- **Criptografia entre pares (MSE/PE)** oferece três modos. **Desativada** só aceita conexões sem criptografia do protocolo. **Preferir criptografia** é o padrão e permite conexões sem criptografia. **Exigir criptografia** só aceita conexões com RC4 e pode reduzir a quantidade de pares. Essa proteção é limitada e não cobre DNS ou anúncios a rastreadores. A antiga opção marcada migra para **Exigir** e a desmarcada para **Preferir**.
- **Usar somente o adaptador selecionado** vincula a escuta e a saída do libtorrent aos endereços IPv4 e IPv6 do adaptador. Se faltar uma família de endereços, bloqueia os pares dessa família. Sem nenhum endereço utilizável, suspende a rede até a reconexão. Pausas manuais são preservadas. A vinculação desliga a descoberta local e o mapeamento automático de portas.

Conecte a VPN antes de abrir o Fluxo pela primeira vez, pois downloads antigos podem retomar antes da configuração. Selecione o adaptador virtual da VPN e salve. O rodapé mostra o adaptador escolhido. Se ele for renomeado ou reinstalado, talvez seja necessário selecioná-lo de novo.

O Fluxo verifica o adaptador aproximadamente a cada segundo. Ele não valida se o túnel continua ativo com o adaptador disponível, nem controla o DNS do Windows ou o roteamento do sistema. Mantenha o bloqueio de rede da VPN (kill switch) ativado.

## Porta de entrada e compartilhamento

Em **Configurações → Geral**, marque **Não tentar outra porta se esta estiver ocupada** para limitar a escuta à porta escolhida. Se ela estiver indisponível, o Fluxo ainda pode iniciar conexões de saída.

A pausa automática passou para **Geral → Compartilhamento**. A meta vale por transferência e só é aplicada após a conclusão.

- **Imediatamente** (zero) mantém o padrão anterior. Pode haver upload durante o download. Pausar logo ao concluir reduz a disponibilidade para os outros participantes.
- **1,00** mantém o compartilhamento até enviar o equivalente ao volume baixado. **2,00** corresponde ao dobro. O Fluxo usa os totais acumulados da transferência, incluindo o envio durante o download. Se não houver volume baixado registrado, usa o tamanho selecionado como base. Sem pares interessados, pode levar tempo indeterminado para chegar à meta.
- Desmarque a pausa automática para compartilhar sem meta. Use **Retomar** para voltar a compartilhar após uma pausa. Passe o mouse sobre o estado de uma transferência concluída para consultar a proporção atual. A contagem local pode diferir da usada pelo rastreador.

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
