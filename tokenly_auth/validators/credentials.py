"""
Validation module for checking the structural integrity of user credentials.
Ensures that usernames and passwords meet specific length and complexity requirements.
"""

from functools import wraps

from tokenly_auth.exceptions import InvalidCredentialsError


def validate_creds_structure(func):
    """
    Decorator to validate the structure of user credentials (username and password).

    Validates:
    - Presence of username and password.
    - Username length (3-15 chars) and alphanumeric content.
    - Password complexity:
        - Minimum 8 characters.
        - At least one uppercase letter.
        - At least one lowercase letter.
        - At least one digit.
        - At least one special character.

    Args:
        func (Callable): The function to be decorated.

    Returns:
        Callable: The wrapped function with validation logic.

    Raises:
        InvalidCredentialsError: If any validation rule is violated.
    """

    @wraps(func)
    def wrapper(user_name: str, password: str, *args, **kwargs):
        """
        Internal wrapper that performs credential validation.

        Args:
            User (userdata): User object containing credentials to validate.
            *args: Variable length argument list.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Any: The result of the decorated function if validation passes.
        """
        if not user_name or not password:
            raise InvalidCredentialsError("Username and password are required")

        if len(user_name) < 3 or len(user_name) > 15:
            raise InvalidCredentialsError("Username must be between 3 and 15 characters")

        if not user_name.isalnum():
            raise InvalidCredentialsError(
                "Username must be alphanumeric; no special characters allowed"
            )

        if len(password) < 8:
            raise InvalidCredentialsError("Password must be at least 8 characters long")

        if not any(char.isupper() for char in password):
            raise InvalidCredentialsError("Password must contain at least one uppercase letter")

        if not any(char.islower() for char in password):
            raise InvalidCredentialsError("Password must contain at least one lowercase letter")

        if not any(char.isdigit() for char in password):
            raise InvalidCredentialsError("Password must contain at least one digit")

        if not any(char in "!@#$%^&*()-_=+[]{}|;:,.<>?/" for char in password):
            raise InvalidCredentialsError("Password must contain at least one special character")

        return func(user_name, password, *args, **kwargs)

    return wrapper
