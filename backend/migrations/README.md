## Database migrations

The API only calls SQLAlchemy create_all automatically in development. For production, create and review an Alembic migration before deployment.

From the backend directory:

    alembic revision --autogenerate -m "initial schema"
    alembic upgrade head

Review generated migration scripts before applying them. Back up production data first. Do not use create_all as a production migration mechanism.
