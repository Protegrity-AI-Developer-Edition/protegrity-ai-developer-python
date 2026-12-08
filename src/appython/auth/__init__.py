"""
Developer Edition SSO sign-in.

    from appython import auth
    auth.login()            # opens the browser, or prompts for a code on remote machines
    auth.status()
    auth.logout()

Use ``auth.login()`` from a notebook on a remote kernel (Colab, SageMaker), where
``!pty auth login`` cannot read the pasted code.
"""

from appython.auth.credentials import CredentialsError, credentials_path
from appython.auth.login import LoginError, login, logout
from appython.auth.status import status

__all__ = [
    "CredentialsError",
    "LoginError",
    "credentials_path",
    "login",
    "logout",
    "status",
]
