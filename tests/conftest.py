"""Configuracion de los tests.

Los tests usan clientes boto3 reales con botocore.stub.Stubber: no hacen
ninguna llamada real y no necesitan credenciales. Se retira AWS_PROFILE para
que un perfil local del desarrollador (que puede requerir dependencias o
credenciales) no impida crear los clientes.
"""

import os

os.environ.pop("AWS_PROFILE", None)
