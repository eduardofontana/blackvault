# BLACKVAULT

Encrypt. Store. Break.

BlackVault é uma ferramenta local de segurança com dois recursos principais:

- Um cofre de senhas criptografado com AES-256-GCM e chave derivada com Argon2id.
- Utilitários educacionais para identificação, geração e quebra autorizada de hashes.

## Recursos

### Cofre de Senhas

- Criptografia autenticada com AES-256-GCM.
- Derivação de chave com Argon2id.
- Salt aleatório por cofre, armazenado no cabeçalho do arquivo criptografado.
- A master password não é salva pela aplicação.
- Cada comando desbloqueia o cofre apenas durante a execução daquele processo.
- Cópia para área de transferência com limpeza automática quando `pyperclip` está disponível.
- Escrita atômica do arquivo do cofre para reduzir risco de corrupção.

### Hash Cracker

- Detecção e geração de MD5, SHA-1 e SHA-256.
- Ataque por wordlist.
- Ataque brute-force com validação de parâmetros e limite de tamanho.
- Benchmark simples de algoritmos.

## Instalação

Requisitos:

- Python 3.11+
- pip

Ambiente recomendado no Windows:

```powershell
python -m venv .venv
.\.venv\Scripts\activate
pip install -r requirements-dev.txt
```

Para instalar apenas dependências de uso:

```powershell
pip install -r requirements.txt
```

## Como Usar

Executar sem instalar o pacote:

```powershell
python run.py --help
```

Ou instalar em modo editável:

```powershell
pip install -e .
blackvault --help
```

## Cofre

Criar um novo cofre:

```powershell
python run.py vault init
```

Adicionar uma credencial:

```powershell
python run.py vault add -s github.com -u usuario@example.com
```

Listar credenciais:

```powershell
python run.py vault list
```

Buscar por site, usuário ou tag:

```powershell
python run.py vault list --search github
```

Ver uma credencial pelo ID:

```powershell
python run.py vault get <credential-id>
```

Copiar a senha para a área de transferência:

```powershell
python run.py vault get <credential-id> --copy
```

Excluir uma credencial:

```powershell
python run.py vault delete <credential-id>
```

Ver estatísticas:

```powershell
python run.py vault stats
```

Gerar uma senha:

```powershell
python run.py vault generate --length 20
```

Comandos que leem ou alteram dados criptografados pedem a master password. Também é possível passar `--master-password`, mas isso pode expor a senha no histórico do terminal ou em listagens de processo. Prefira o prompt interativo para uso real.

Exemplo:

```powershell
python run.py vault list --master-password "sua-master-password"
```

## Hash Cracker

Detectar tipo de hash:

```powershell
python run.py crack detect 5f4dcc3b5aa765d61d8327deb882cf99
```

Gerar hash:

```powershell
python run.py crack hash "password" --algorithm md5
```

Quebrar hash com wordlist:

```powershell
python run.py crack wordlist --hash 5f4dcc3b5aa765d61d8327deb882cf99 --wordlist wordlists/sample.txt --algorithm md5
```

Brute-force com limite controlado:

```powershell
python run.py crack brute --hash <hash> --min 4 --max 6 --charset alphanum --algorithm sha256
```

Benchmark:

```powershell
python run.py crack benchmark
```

## Testes

```powershell
python -m pytest tests -q
```

## Onde Fica o Cofre

Por padrão, o arquivo do cofre fica em:

```text
C:\Users\<seu-usuario>\.blackvault\vault.bv
```

Se você esquecer a master password, o conteúdo do cofre não pode ser recuperado. Faça backup do arquivo `vault.bv` antes de remover ou recriar o cofre.

## Estrutura do Projeto

```text
core/
  crypto.py      Criptografia AES-GCM e Argon2id
  vault.py       Persistência e operações do cofre
  cracker.py     Detecção, wordlist, brute-force e benchmark
  utils.py       Utilitários de CLI, formatação e logging
cli/
  main.py        Definição dos comandos Click
  commands.py    Handlers dos comandos
config/
  settings.py    Gerenciamento de configurações
tests/
  test_crypto.py
  test_vault_integration.py
```

## Notas de Segurança

- Este projeto não passou por auditoria de segurança.
- Use uma master password longa e única.
- Não passe senhas via argumento de linha de comando em uso real.
- Mantenha backups do arquivo `vault.bv`.
- Use os recursos de hash cracking apenas em dados e sistemas que você tem autorização para testar.

## Aviso Legal

Uso exclusivamente educacional e autorizado. Não use este projeto para acessar sistemas, contas ou dados sem permissão.
