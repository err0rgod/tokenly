"""
Validation module for checking the structural integrity of user credentials.
Ensures that usernames and passwords meet specific length and complexity requirements.

The decorator delegates to :func:`tokenly_auth.validators.policies.validate_username`
and :func:`tokenly_auth.validators.policies.validate_password` with the default
policies, which reproduce the exact rules and messages this module has always
enforced.
"""

from functools import wraps

from tokenly_auth.exceptions import InvalidCredentialsError
from tokenly_auth.validators.policies import validate_password, validate_username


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

        validate_username(user_name)
        validate_password(password)

        return func(user_name, password, *args, **kwargs)

    return wrapper
