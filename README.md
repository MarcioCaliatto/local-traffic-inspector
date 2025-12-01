# Local Traffic Inspector

Sistema de inspeção e análise de tráfego de rede local com dashboard web interativa.

## 🚀 Funcionalidades

- Captura e análise de tráfego de rede
- Dashboard web com visualizações interativas
- Análise de DNS, SSL, WHOIS, RDAP e GeoIP
- Quarentena de conexões suspeitas
- Interface moderna construída com React + TypeScript

## 📁 Estrutura do Projeto

```
local-traffic-inspector/
├── client/          # Dashboard React (frontend)
├── src/            # Servidor e lógica de análise (backend)
└── package.json    # Dependências do projeto
```

## 🛠️ Instalação

### Backend

```bash
npm install
```

### Frontend

```bash
cd client
npm install
```

## 🎯 Uso

### Iniciar o servidor backend

```bash
npm start
```

### Iniciar o dashboard (desenvolvimento)

```bash
cd client
npm run dev
```

### Build do dashboard para produção

```bash
cd client
npm run build
```

## 📦 Tecnologias

### Backend
- Node.js + TypeScript
- Express
- Better-SQLite3
- GeoIP-Lite
- SSL Checker
- WHOIS

### Frontend
- React 19
- TypeScript
- Vite
- Tailwind CSS
- Recharts
- Radix UI

## 📝 Licença

ISC
