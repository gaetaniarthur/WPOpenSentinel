"""A intenção de recarregar deve sobreviver à falha do serviço e a um novo processo."""
import importlib.util
import os
from pathlib import Path
import subprocess
import tempfile
from unittest.mock import patch

path = Path(__file__).resolve().parents[2] / "host/usr/local/lib/woso-guarda/banidor.py"
spec = importlib.util.spec_from_file_location("banidor", path)
banidor = importlib.util.module_from_spec(spec)
spec.loader.exec_module(banidor)

with tempfile.TemporaryDirectory() as tmp:
    banidor.SAIDA = tmp
    banidor.ESTADO = str(Path(tmp) / "estado")
    estado = {"bans": {}}
    sucesso = subprocess.CompletedProcess([], 0, "", "")
    falha = subprocess.CalledProcessError(1, ["nginx", "-s", "reload"])
    with patch.dict(os.environ, {"WOSO_BANIDOR_SEM_NGINX": ""}), \
         patch.object(banidor, "nginx_ctr", return_value="lab"), \
         patch.object(banidor, "faixas_robos", return_value=[]), \
         patch.object(banidor.subprocess, "run", side_effect=[sucesso, falha, sucesso, sucesso]) as run:
        try:
            banidor.aplicar_geo(estado)
        except subprocess.CalledProcessError:
            pass
        else:
            raise AssertionError("a falha da recarga deve ser comunicada")
        assert banidor.aplicar_geo(estado), "arquivos iguais ainda aguardam recarga"
        assert not banidor.aplicar_geo(estado), "a recarga confirmada encerra as tentativas"
        assert [call.args[0][-1] for call in run.call_args_list] == ["-q", "reload", "-q", "reload"]
print("OK      recarga pendente repetida e concluída")
