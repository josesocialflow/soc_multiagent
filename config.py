import os

from dotenv import load_dotenv

load_dotenv()

class Config:
    # Api Keys Principales
    OPENAI_API_KEY = os.getenv('OPENAI_API_KEY')
    TAVILY_API_KEY = os.getenv('TAVILY_API_KEY')
    VIRUSTOTAL_API_KEY = os.getenv('VIRUSTOTAL_API_KEY')

    # Gmail configuration
    GOOGLE_CREDENTIALS_FILE = os.getenv('GOOGLE_CREDENTIALS_FILE')
    GMAIL_TOKEN_FILE = os.getenv('GMAIL_TOKEN_FILE')

    # SOC email configuration
    SOC_EMAIL_RECIPIENT = os.getenv('SOC_EMAIL_RECIPIENT')
    SOC_EMAIL_SENDER = os.getenv('SOC_EMAIL_SENDER')

    # Telegram configuration
    TELEGRAM_BOT_TOKEN = os.getenv('AGENTE_TELEGRAM_TOKEN')
    TELEGRAM_CHAT_ID = os.getenv('AGENTE_TELEGRAM_CHAT_ID')

    # APIs opcionales de threat intelligence
    ABUSEIPDB_API_KEY = os.getenv('ABUSEIPDB_API_KEY') or os.getenv('ABUSEIP_APY_KEY')
    METADEFENDER_API_KEY = os.getenv('METADEFENDER_API_KEY')

    # Configuracion  del SOC
    WEBHOOK_PORT = 8000
    DASHBOARD_PORT = 8501

    # Configuracion de los modelos
    MODEL_NAME = "gpt-4o-mini"


    # Validacion de configuracion critica
    @classmethod
    def validate_required_config(cls):
        required_keys = [
            ("OPENAI_API_KEY", cls.OPENAI_API_KEY),
            ("TAVILY_API_KEY", cls.TAVILY_API_KEY),
            ("VIRUSTOTAL_API_KEY", cls.VIRUSTOTAL_API_KEY),
            ("ABUSEIPDB_API_KEY", cls.ABUSEIPDB_API_KEY),
            ("METADEFENDER_API_KEY", cls.METADEFENDER_API_KEY)
        ]
        missing_keys = [key for key, value in required_keys if not value]
        if missing_keys:
            raise ValueError(f"Faltan las siguientes variables de entorno: {', '.join(missing_keys)}")
        return True
config = Config()
