from supervisor import procesar_alerta

alerta = """
Alerta EDR: conexión desde 185.220.101.1
a hxxp://evil[.]com/payload
con hash d41d8cd98f00b204e9800998ecf8427e
"""

resultado = procesar_alerta(alerta)
print(resultado["messages"][-1].content)
