# Use Python official image as a base
FROM python:3.9-slim

# Set the working directory
WORKDIR /app

# Ensure /app directory is writable
RUN mkdir -p /app && chmod -R 777 /app

# Copy the current directory contents into the container
COPY . .

# Install dependencies
RUN pip3 install flask

# Expose the port Flask runs on
EXPOSE 5000

# Command to run the Flask app
CMD ["python3", "/app/app.py"]

