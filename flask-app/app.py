from flask import Flask, request, render_template, redirect, url_for, flash
import logging
from logging.handlers import RotatingFileHandler
from datetime import datetime
import threading
import time

app = Flask(__name__)
app.secret_key = 'supersecretkey'

# Set up logging
log_formatter = logging.Formatter('%(asctime)s - %(message)s')
log_file = '/app/flask_app.log'

handler = RotatingFileHandler(log_file, maxBytes=1000000, backupCount=1)
handler.setFormatter(log_formatter)
handler.setLevel(logging.INFO)
app.logger.addHandler(handler)
app.logger.setLevel(logging.INFO)

# Function to log the current time every 10 seconds
def log_time_messages():
    while True:
        current_time = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        app.logger.info(f"------------ Current Time: {current_time} ------------ ")
        time.sleep(10)

# Start the background thread for time logging
time_thread = threading.Thread(target=log_time_messages, daemon=True)
time_thread.start()

@app.route('/')
def home():
    ip_address = request.remote_addr
    message = request.args.get('message', '')  # Get the message from the query string
    return render_template('index.html', message=message)  # Render the updated homepage

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        ip_address = request.remote_addr

        # Log login attempt with IP and username
        app.logger.info(f"Login attempt from IP: {ip_address}, Username: {username}")

        # Flash a message and redirect back to the index page
        return redirect(url_for('home', message=f"Hello user {username}!"))

    return render_template('login.html')  # Render the login page

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000)

