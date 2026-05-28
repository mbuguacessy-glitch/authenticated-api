from sqlalchemy import create_engine, Column, Integer, String, Boolean, DateTime, ForeignKey
from sqlalchemy.orm import declarative_base, relationship, Session
from datetime import datetime, timezone
from dotenv import load_dotenv
import os

load_dotenv()

DATABASE_URL = os.getenv("DATABASE_URL")
engine = create_engine(DATABASE_URL, echo=False)
Base = declarative_base()


class User(Base):
    """Admin users who can log in and manage the system."""
    __tablename__ = "users"

    id = Column(Integer, primary_key=True)
    name = Column(String, nullable=False)
    email = Column(String, unique=True, nullable=False)
    password = Column(String, nullable=False)  # stored as bcrypt hash
    role = Column(String, default="admin")
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))

    def __repr__(self):
        return f"<User id={self.id} email={self.email} role={self.role}>"


class APIKey(Base):
    """API keys for client machine-to-machine access."""
    __tablename__ = "api_keys"

    id = Column(Integer, primary_key=True)
    client_name = Column(String, nullable=False)
    key_hash = Column(String, unique=True, nullable=False)  # hashed key
    is_active = Column(Boolean, default=True)
    requests = Column(Integer, default=0)  # usage tracking
    last_used = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))

    def __repr__(self):
        return f"<APIKey id={self.id} client={self.client_name} requests={self.requests}>"


if __name__ == "__main__":
    print("Creating tables...")
    Base.metadata.create_all(engine)
    print("Tables created successfully.")

    # Create a default admin user
    from passlib.context import CryptContext
    pwd_context = CryptContext(
        schemes=["bcrypt"], deprecated="auto", bcrypt__rounds=12)

    with Session(engine) as session:
        existing = session.query(User).filter(
            User.email == "admin@example.com").first()
        if not existing:
            admin = User(
                name="Admin",
                email="admin@example.com",
                password=pwd_context.hash("admin123"[:72]),
                role="admin"
            )
            session.add(admin)
            session.commit()
            print(f"Admin user created: admin@example.com / admin123")
        else:
            print("Admin user already exists.")
