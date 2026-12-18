FROM node:22-slim
WORKDIR /app
COPY . .
RUN node scripts/build-extension.js
ENV VYBRIUM_DATA_DIR=/data HOST=0.0.0.0
VOLUME /data
EXPOSE 8787
USER node
CMD ["node", "--no-warnings", "server/src/index.js"]
