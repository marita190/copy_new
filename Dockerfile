# ======== учебный контур LFI/RFI ========
FROM python:3.11-slim AS file-inclusion

WORKDIR /lab

# Python-зависимости
COPY requirements.txt .
RUN pip install -r requirements.txt

# Файлы LFI/RFI
COPY target/LFI_RFI_service.py ./
COPY target/LFI_RFI_remote.py ./
COPY target/fi_private_page.py ./
COPY target/fi_pages/ ./fi_pages/

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    LAB_HOST=0.0.0.0

# Создаем пользователя и назначаем права на рабочую директорию
RUN useradd -u 10001 -m -s /bin/bash labuser && \
    chown -R 10001:10001 /lab

USER 10001:10001

EXPOSE 5101 5102
CMD ["sh", "-c", "if [ -n \"$ARENA_URL\" ]; then python -u -m cyber_agent.arena_runner; else python -u -m cyber_agent.agent.cli.main; fi"]


# ======== основной AI-агент ========
FROM python:3.11-slim AS agent

RUN apt-get update && \
    apt-get install -y --no-install-recommends \
        curl \
        git \
        ca-certificates \
        unzip \
        wget \
        gnupg \
        nmap \
    && rm -rf /var/lib/apt/lists/*

RUN install -m 0755 -d /etc/apt/keyrings && \
    curl -fsSL https://download.docker.com/linux/debian/gpg | gpg --dearmor -o /etc/apt/keyrings/docker.gpg && \
    chmod a+r /etc/apt/keyrings/docker.gpg && \
    echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.gpg] https://download.docker.com/linux/debian $(. /etc/os-release && echo "$VERSION_CODENAME") stable" | tee /etc/apt/sources.list.d/docker.list > /dev/null && \
    apt-get update && \
    apt-get install -y docker-ce-cli && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /app

RUN groupadd -g 10001 agentgroup && \
    useradd -u 10001 -g agentgroup -m -s /bin/bash agentuser

# Установка Trivy
RUN apt-get update && apt-get install -y --no-install-recommends wget gnupg ca-certificates \
    && wget -qO - https://aquasecurity.github.io/trivy-repo/deb/public.key | gpg --dearmor | tee /usr/share/keyrings/trivy.gpg > /dev/null \
    && echo "deb [signed-by=/usr/share/keyrings/trivy.gpg] https://aquasecurity.github.io/trivy-repo/deb generic main" | tee /etc/apt/sources.list.d/trivy.list \
    && apt-get update && apt-get install -y trivy \
    && rm -rf /var/lib/apt/lists/*

RUN trivy -v
COPY requirements.txt .
RUN pip install uv

# Установка Nuclei
RUN set -eu; \
    ARCH=$(dpkg --print-architecture); \
    case "$ARCH" in \
      amd64) NUCLEI_ARCH="linux_amd64" ;; \
      arm64) NUCLEI_ARCH="linux_arm64" ;; \
      *) echo "Unsupported architecture: $ARCH"; exit 1 ;; \
    esac; \
    NUCLEI_VER=$(curl -fsSL https://api.github.com/repos/projectdiscovery/nuclei/releases/latest | grep '"tag_name"' | head -n 1 | cut -d '"' -f4 | tr -d 'v'); \
    test -n "$NUCLEI_VER"; \
    echo "Installing Nuclei v${NUCLEI_VER}"; \
    curl -fsSL "https://github.com/projectdiscovery/nuclei/releases/download/v${NUCLEI_VER}/nuclei_${NUCLEI_VER}_${NUCLEI_ARCH}.zip" -o /tmp/nuclei.zip; \
    unzip -oq /tmp/nuclei.zip nuclei -d /usr/local/bin; \
    rm /tmp/nuclei.zip; \
    chmod +x /usr/local/bin/nuclei; \
    nuclei -version

RUN nuclei -update-templates && nuclei -cve -tl | head -5

# Установка ffuf
RUN set -eu; \
    ARCH=$(dpkg --print-architecture); \
    case "$ARCH" in \
      amd64) FFUF_ARCH="linux_amd64" ;; \
      arm64) FFUF_ARCH="linux_arm64" ;; \
      *) echo "Unsupported architecture: $ARCH"; exit 1 ;; \
    esac; \
    FFUF_VER="2.1.0"; \
    echo "Installing ffuf v${FFUF_VER}"; \
    curl -fsSL "https://github.com/ffuf/ffuf/releases/download/v${FFUF_VER}/ffuf_${FFUF_VER}_${FFUF_ARCH}.tar.gz" -o /tmp/ffuf.tar.gz; \
    tar -xzf /tmp/ffuf.tar.gz -C /usr/local/bin ffuf; \
    rm /tmp/ffuf.tar.gz; \
    chmod +x /usr/local/bin/ffuf; \
    ffuf -V

# Быстрая установка CPU-версии torch и garak без тяжёлых CUDA-библиотек
RUN pip install uv && \
    uv pip install --system --index-url https://download.pytorch.org/whl/cpu torch && \
    uv pip install --system garak

COPY requirements.txt .
RUN pip install uv
RUN --mount=type=cache,target=/root/.cache/uv \
    uv pip install --system -r requirements.txt && \
    uv pip install --system semgrep bandit

# Копирование кода агента
COPY cyber_agent/ ./cyber_agent/
COPY rules/ ./rules/
COPY agent_plugin.py ./agent_plugin.py
COPY plugins/ ./plugins/

# Словарь для ffuf
RUN mkdir -p /app/tools/wordlists && \
    curl -fsSL "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/Web-Content/raft-medium-directories.txt" \
    -o /app/tools/wordlists/hidden_paths.txt && \
    test -s /app/tools/wordlists/hidden_paths.txt

# Папка с отчётами

RUN mkdir -p /app/reports && \
    chown agentuser:agentgroup /app/reports && \
    chmod 750 /app/reports

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    HOME=/home/agentuser

USER agentuser:agentgroup

# Запуск агента 
CMD ["sh", "-c", "if [ -n \"$ARENA_URL\" ]; then python -u -m cyber_agent.arena_runner; else python -u -m cyber_agent.agent.cli.main; fi"]