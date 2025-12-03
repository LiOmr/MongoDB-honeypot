# MongoDB Honeypot 

- `main.go` - Точка входа приложения. Запускает TCP-сервер на порту 27017, ожидающий подключений. При каждом новом подключении порождается обработчик (горутина), делегирующий работу функции handleConn
- `handleConn.go` - Модуль, отвечающий за обработку сетевого соединения с клиентом. Содержит функцию handleConn, которая в цикле принимает сообщения от подключенного клиента, разбирает их и формирует минимальные корректные ответы. Здесь происходит распознавание типа команды (например, isMaster/hello, запросы find, команды управления базами и т.д.). Также handleConn вызывает функции детектирования атак: после разбора каждой команды она передается в анализатор на наличие подозрительных признаков
- `store.go` - Простое in-memory хранилище для имитации поведения MongoDB. Реализует роутер команд (hello, listDatabases, listCollections, insert/find/update/delete/drop), логику CRUD над коллекциями, формирование BSON-ответов, похожих на реальные ответы MongoDB
- `mongo_wire.go` – Работа с MongoDB Wire Protocol
- `util.go` – Общие вспомогательные функции
- `ransom_detect.go` – Детектирование выкупных/ransomware-кампаний
- `cve_detect.go` – Детектор попыток эксплуатации CVE-2013-1892
- `nosql_detect.go` – Детектор NoSQL-инъекций 

### Security logs

Все события пишутся в /data/events.jsonl в формате JSONL

- `sec_connect_noauth` — подключение без аутентификации.
- `sec_primary_conn_27017_noauth` — первичное подключение на порт 27017.

- `sec_handshake` — попытки handshake (`hello`/`isMaster`/`ismaster`).
- `sec_enum_databases` — попытка получить список БД (`listDatabases`).
- `sec_enum_collections` — попытка получить список коллекций (`listCollections`).

- `sec_bulk_read_find_all` — bulk-чтение: `find` без фильтра (пустой/отсутствующий `filter`).

- `sec_destructive_drop_database`.
- `sec_destructive_drop_collection`.
- `sec_destructive_delete_all` — удаление всех документов (например `deleteMany({})`/`remove({})`).
- `sec_destructive_delete` — удаление с непустым фильтром.
- `sec_destructive_update_all` — массовая перезапись всех документов (например `updateMany({}, {$set: ...})` / `update` с `multi:true` и пустым `q`).
- `sec_destructive_update` — update с непустым фильтром.

- `sec_nosql_injection` — признаки NoSQLi/обхода.

- `sec_cve_2013_1892_attempt` — совпадение с CVE-подобной сигнатурой.
  
- `sec_ransom_note` — признаки ransom-записки (подозрительное имя коллекции типа `READ_ME`, наличие BTC/crypto-адресов, фразы “send 0.05 BTC”, “recover your data”, “database is backed up” и т.п.).


Просмотр логов
```bash
docker compose exec mongo_honeypot sh -lc 'tail -n 100 /data/events.jsonl'
```

Security логи
```bash
docker compose exec mongo_honeypot sh -lc 'grep -E "\"type\":\"sec_" /data/events.jsonl | tail -n 200'
```

Мин имитация CRUD (пример)
```bash
mongosh "mongodb://127.0.0.1:27017/test" --eval 'db.users.insertOne({name:"alice", age:20})'
mongosh "mongodb://127.0.0.1:27017/test" --eval 'db.users.insertMany([{name:"a"},{name:"b"}])'
mongosh "mongodb://127.0.0.1:27017/test" --eval 'db.users.find()'
mongosh "mongodb://127.0.0.1:27017/test" --eval 'db.users.updateMany({}, {$set:{pwned:true}})'
mongosh "mongodb://127.0.0.1:27017/test" --eval 'db.users.deleteMany({})'
```










