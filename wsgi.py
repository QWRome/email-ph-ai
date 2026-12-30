"""
wsgi.py - WSGI Application Entry Point for Vercel Deployment
"""
import sys
import traceback

try:
    from app import app
    
    # For Vercel serverless
    if __name__ == '__main__':
        app.run()
        
except Exception as e:
    print(f"[!] WSGI Error: {e}", file=sys.stderr)
    traceback.print_exc()
    
    # Create a minimal app that displays the error
    from flask import Flask
    error_app = Flask(__name__)
    
    @error_app.route('/')
    def error():
        return f"<pre>WSGI Initialization Error:\n{traceback.format_exc()}</pre>", 500
    
    app = error_app
