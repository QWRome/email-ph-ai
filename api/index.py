"""
Vercel Serverless Function - Flask App
"""
import sys
import os

# Add parent directory to Python path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# Import and export Flask app for Vercel
from app import app



