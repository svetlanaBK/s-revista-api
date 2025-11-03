from fastapi import FastAPI, HTTPException, UploadFile, File, Form, Depends, Body, Header
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from typing import List, Optional
from sqlalchemy import create_engine, Column, Integer, String, Text, ForeignKey, DateTime, Boolean
from sqlalchemy.orm import declarative_base, sessionmaker, relationship
from datetime import datetime, timedelta
import os
import shutil
import jwt
from passlib.hash import pbkdf2_sha256

JWT_SECRET = os.getenv("JWT_SECRET", "dev-secret-change")
JWT_EXPIRE_MIN = 60 * 24

DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./news.db")
engine = create_engine(DATABASE_URL, connect_args={"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {})
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()

UPLOAD_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), 'uploads'))
os.makedirs(UPLOAD_DIR, exist_ok=True)

class User(Base):
	__tablename__ = "users"
	id = Column(Integer, primary_key=True, index=True)
	username = Column(String(100), unique=True, index=True, nullable=False)
	password_hash = Column(String(255), nullable=False)
	is_admin = Column(Boolean, default=False)

class Category(Base):
	__tablename__ = "categories"
	id = Column(Integer, primary_key=True, index=True)
	name = Column(String(100), unique=True, index=True, nullable=False)
	slug = Column(String(120), unique=True, index=True, nullable=False)
	articles = relationship("Article", back_populates="category")

class Article(Base):
	__tablename__ = "articles"
	id = Column(Integer, primary_key=True, index=True)
	title = Column(String(300), nullable=False)
	summary = Column(Text, default="")
	content = Column(Text, default="")
	image_url = Column(String(500), default="")
	author = Column(String(200), default="Redação")
	published_at = Column(DateTime, default=datetime.utcnow)
	category_id = Column(Integer, ForeignKey("categories.id"), index=True)
	category = relationship("Category", back_populates="articles")

class CategoryOut(BaseModel):
	id: int
	name: str
	slug: str
	class Config:
		from_attributes = True

class ArticleOut(BaseModel):
	id: int
	title: str
	summary: str
	content: str
	image_url: str
	author: str
	published_at: datetime
	category: Optional[CategoryOut]
	class Config:
		from_attributes = True

class AuthOut(BaseModel):
	token: str
	username: str
	is_admin: bool

class Creds(BaseModel):
	username: str
	password: str

app = FastAPI(title="S Revista API")
app.add_middleware(
	CORSMiddleware,
	allow_origins=["*"],
	allow_credentials=True,
	allow_methods=["*"],
	allow_headers=["*"],
)

# Serve uploaded files
app.mount("/uploads", StaticFiles(directory=UPLOAD_DIR), name="uploads")

Base.metadata.create_all(bind=engine)

# Auth helpers

def create_token(user: User) -> str:
	exp = datetime.utcnow() + timedelta(minutes=JWT_EXPIRE_MIN)
	payload = {"sub": user.username, "uid": user.id, "is_admin": user.is_admin, "exp": exp}
	return jwt.encode(payload, JWT_SECRET, algorithm="HS256")


def get_current_user(authorization: Optional[str] = Header(None)):
	if not authorization:
		raise HTTPException(status_code=401, detail="Missing Authorization header")
	parts = authorization.split()
	if len(parts) != 2 or parts[0].lower() != "bearer":
		raise HTTPException(status_code=401, detail="Invalid Authorization header")
	token = parts[1]
	try:
		payload = jwt.decode(token, JWT_SECRET, algorithms=["HS256"])
	except jwt.PyJWTError:
		raise HTTPException(status_code=401, detail="Invalid token")
	return payload


def admin_required(payload = Depends(get_current_user)):
	if not payload.get("is_admin"):
		raise HTTPException(status_code=403, detail="Admin only")
	return payload

@app.post("/auth/register", response_model=AuthOut)
def register(creds: Creds):
	db = SessionLocal()
	try:
		username = creds.username
		password = creds.password
		if not username or not password:
			raise HTTPException(status_code=422, detail="username e password são obrigatórios")
		existing = db.query(User).filter(User.username == username).first()
		if existing:
			raise HTTPException(status_code=400, detail="Nome de usuário já em uso")
		user = User(username=username, password_hash=pbkdf2_sha256.hash(password), is_admin=False)
		db.add(user)
		db.commit()
		db.refresh(user)
		token = create_token(user)
		return {"token": token, "username": user.username, "is_admin": user.is_admin}
	finally:
		db.close()

@app.post("/auth/login", response_model=AuthOut)
def login(creds: Creds):
	db = SessionLocal()
	try:
		username = creds.username
		password = creds.password
		if not username or not password:
			raise HTTPException(status_code=422, detail="username e password são obrigatórios")
		user = db.query(User).filter(User.username == username).first()
		if not user or not pbkdf2_sha256.verify(password, user.password_hash):
			raise HTTPException(status_code=401, detail="Credenciais inválidas")
		token = create_token(user)
		return {"token": token, "username": user.username, "is_admin": user.is_admin}
	finally:
		db.close()

@app.get("/health")
def health():
	return {"status": "ok"}

@app.get("/categories", response_model=List[CategoryOut])
def list_categories():
	db = SessionLocal()
	try:
		rows = db.query(Category).order_by(Category.name).all()
		return [
			{"id": c.id, "name": c.name, "slug": c.slug}
			for c in rows
		]
	finally:
		db.close()

@app.get("/articles", response_model=List[ArticleOut])
def list_articles(category: Optional[str] = None, q: Optional[str] = None, limit: int = 20, offset: int = 0):
	db = SessionLocal()
	try:
		query = db.query(Article).order_by(Article.published_at.desc())
		if category:
			query = query.join(Category).filter(Category.slug == category)
		if q:
			like = f"%{q}%"
			query = query.filter((Article.title.ilike(like)) | (Article.summary.ilike(like)) | (Article.content.ilike(like)))
		items = query.offset(offset).limit(limit).all()
		out = []
		for a in items:
			cat = a.category
			out.append({
				"id": a.id,
				"title": a.title,
				"summary": a.summary or "",
				"content": a.content or "",
				"image_url": a.image_url or "",
				"author": a.author or "Redação",
				"published_at": a.published_at,
				"category": ({"id": cat.id, "name": cat.name, "slug": cat.slug} if cat else None),
			})
		return out
	finally:
		db.close()

@app.get("/articles/{article_id}", response_model=ArticleOut)
def get_article(article_id: int):
	db = SessionLocal()
	try:
		item = db.query(Article).filter(Article.id == article_id).first()
		if not item:
			raise HTTPException(status_code=404, detail="Article not found")
		cat = item.category
		return {
			"id": item.id,
			"title": item.title,
			"summary": item.summary or "",
			"content": item.content or "",
			"image_url": item.image_url or "",
			"author": item.author or "Redação",
			"published_at": item.published_at,
			"category": ({"id": cat.id, "name": cat.name, "slug": cat.slug} if cat else None),
		}
	finally:
		db.close()

@app.post("/articles", response_model=ArticleOut)
def create_article(
	title: str = Form(...),
	summary: str = Form("") ,
	content: str = Form(""),
	author: str = Form("Redação"),
	category_slug: Optional[str] = Form(None),
	image: Optional[UploadFile] = File(None),
	payload = Depends(admin_required),
):
	db = SessionLocal()
	try:
		category_id = None
		if category_slug:
			cat = db.query(Category).filter(Category.slug == category_slug).first()
			if cat:
				category_id = cat.id
		image_url = ""
		if image is not None:
			filename = f"{int(datetime.utcnow().timestamp())}_{image.filename}"
			dest_path = os.path.join(UPLOAD_DIR, filename)
			with open(dest_path, 'wb') as out_file:
				shutil.copyfileobj(image.file, out_file)
			image_url = f"/uploads/{filename}"
		article = Article(
			title=title,
			summary=summary or "",
			content=content or "",
			image_url=image_url,
			author=author or "Redação",
			published_at=datetime.utcnow(),
			category_id=category_id,
		)
		db.add(article)
		db.commit()
		db.refresh(article)
		cat = article.category
		return {
			"id": article.id,
			"title": article.title,
			"summary": article.summary or "",
			"content": article.content or "",
			"image_url": article.image_url or "",
			"author": article.author or "Redação",
			"published_at": article.published_at,
			"category": ({"id": cat.id, "name": cat.name, "slug": cat.slug} if cat else None),
		}
	finally:
		db.close()

@app.patch("/articles/{article_id}", response_model=ArticleOut)
def update_article(
	article_id: int,
	title: Optional[str] = Form(None),
	summary: Optional[str] = Form(None),
	content: Optional[str] = Form(None),
	author: Optional[str] = Form(None),
	category_slug: Optional[str] = Form(None),
	image: Optional[UploadFile] = File(None),
	payload = Depends(admin_required),
):
	db = SessionLocal()
	try:
		item = db.query(Article).filter(Article.id == article_id).first()
		if not item:
			raise HTTPException(status_code=404, detail="Article not found")
		if title is not None:
			item.title = title
		if summary is not None:
			item.summary = summary
		if content is not None:
			item.content = content
		if author is not None:
			item.author = author
		if category_slug is not None:
			cat = db.query(Category).filter(Category.slug == category_slug).first()
			item.category_id = cat.id if cat else None
		if image is not None:
			# remove old local file if exists
			if item.image_url and item.image_url.startswith("/uploads/"):
				old_path = os.path.join(UPLOAD_DIR, os.path.basename(item.image_url))
				if os.path.exists(old_path):
					try: os.remove(old_path)
					except OSError: pass
			filename = f"{int(datetime.utcnow().timestamp())}_{image.filename}"
			dest_path = os.path.join(UPLOAD_DIR, filename)
			with open(dest_path, 'wb') as out_file:
				shutil.copyfileobj(image.file, out_file)
			item.image_url = f"/uploads/{filename}"
		db.commit()
		db.refresh(item)
		cat = item.category
		return {
			"id": item.id,
			"title": item.title,
			"summary": item.summary or "",
			"content": item.content or "",
			"image_url": item.image_url or "",
			"author": item.author or "Redação",
			"published_at": item.published_at,
			"category": ({"id": cat.id, "name": cat.name, "slug": cat.slug} if cat else None),
		}
	finally:
		db.close()

@app.delete("/articles/{article_id}")
def delete_article(article_id: int, payload = Depends(admin_required)):
	db = SessionLocal()
	try:
		item = db.query(Article).filter(Article.id == article_id).first()
		if not item:
			raise HTTPException(status_code=404, detail="Article not found")
		# Remove local file if it was uploaded to /uploads
		if item.image_url and item.image_url.startswith("/uploads/"):
			path = os.path.join(UPLOAD_DIR, os.path.basename(item.image_url))
			if os.path.exists(path):
				try:
					os.remove(path)
				except OSError:
					pass
		db.delete(item)
		db.commit()
		return {"deleted": True}
	finally:
		db.close()

# Simple seed endpoint (dev-only)
@app.post("/dev/seed")
def seed():
	db = SessionLocal()
	try:
		# seed categories
		if db.query(Category).count() == 0:
			categories = [
				Category(name="Política", slug="politica"),
				Category(name="Economia", slug="economia"),
				Category(name="Tecnologia", slug="tecnologia"),
				Category(name="Esportes", slug="esportes"),
			]
			db.add_all(categories)
			db.commit()
		# seed articles
		if db.query(Article).count() == 0:
			cat = db.query(Category).filter(Category.slug == "tecnologia").first()
			now = datetime.utcnow()
			examples = [
				Article(
					title="Novo lançamento de smartphone agita o mercado",
					summary="Fabricante apresenta recursos inovadores e aposta em IA.",
					content="Detalhes completos sobre o lançamento e impacto no mercado...",
					image_url="",
					author="Agência",
					published_at=now,
					category_id=cat.id if cat else None,
				),
				Article(
					title="Crescimento do PIB surpreende analistas",
					summary="Setor de serviços puxa alta no trimestre.",
					content="Análise dos números e perspectivas para o próximo semestre...",
					image_url="",
					author="Redação",
					published_at=now,
				),
			]
			db.add_all(examples)
			db.commit()
		# seed admin user
		if db.query(User).count() == 0:
			admin = User(username="admin", password_hash=pbkdf2_sha256.hash("admin123"), is_admin=True)
			db.add(admin)
			db.commit()
		return {"seeded": True}
	finally:
		db.close()
@app.get("/")
def home():
    return {"mensagem": "API S Revista Online 🚀", "status": "ok"}