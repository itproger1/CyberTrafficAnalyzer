# M9 · Шаг 7 — ручная проверка живого захвата на Linux с libpcap

Назначение: проверить `LinuxLiveSource` на реальной машине Linux с libpcap.
Юнит-тесты (шаг 7 §6) работают с фиктивными сокетами на машине разработки
(Windows) и реального захвата не доказывают; этот чеклист — единственная
проверка подлинности live-пути на Linux. Реальная проверка перенесена в M14
по согласованному плану.

**Машина разработки — Windows**, поэтому ни один пункт с реальным захватом
на ней непроходим. Ничего не устанавливайте и не меняйте системные настройки
(пакеты, `setcap`, группы, firewall) без отдельного решения заказчика —
чеклист рассчитан на машину, где libpcap уже установлен, а права выданы
штатным способом. Приложение **не запускается от root** (проект запрещает) и
**не выполняет `setcap`/`sudo` самостоятельно**.

Все команды — из корня проекта на машине Linux. Код выполняется через
`.venv/bin/python -c "..."` либо интерактивной сессией `.venv/bin/python`
(перед импортом пакета выполните `import sys; sys.path.insert(0, "src")`).

---

## 1. Подготовка и окружение

- [ ] Linux (проверить `uname -a`), Python 3.11.x из `.venv`, scapy 2.6.1
      (`.venv/bin/python -m pip show scapy`).
- [ ] libpcap установлен и виден загрузчику:

      ldconfig -p | grep libpcap   # ожидается libpcap.so.<версия>

- [ ] Проверка, что scapy увидел libpcap:

      from scapy.config import conf
      print(conf.use_pcap)   # должно быть True; False — libpcap не найден

- [ ] Проверка загрузки winpcapy-слоя scapy (статистика драйвера):

      from cybertraffic_analyzer.infrastructure.capture.live_source_linux import (
          _driver_stats_supported,
      )
      print(_driver_stats_supported())   # должно быть True

- [ ] Права выданы одним из штатных способов (выбрать ОДИН):
      `sudo setcap cap_net_raw,cap_net_admin+eip $(readlink -f .venv/bin/python)`
      — либо пользователь состоит в группе `pcap` (libpcap, собранный с ней).

## 2. Обнаружение интерфейсов

- [ ] Перечисление работает **без привилегий**:

      from cybertraffic_analyzer.infrastructure.capture.live_source_linux import (
          available_interfaces,
      )
      for iface in available_interfaces():
          print(iface.id, "|", iface.name, "|", iface.description)
          print("   up:", iface.is_up, "loopback:", iface.is_loopback, iface.addresses)

- [ ] В списке есть реальный интерфейс (eth*/wlan*) и петлевой `lo`
      с `127.0.0.1`; `id`/`name` — имена платформы (`eth0`, `lo`), не GUID.
- [ ] `is_loopback is True` только у `lo`; у активного интерфейса
      `is_up is True` (флаги заполняет libpcap-поставщик — без libpcap все
      `is_up=False`, это ограничение scapy, а не дефект); IPv6-адреса без
      `%` (зона видимости отфильтрована).
- [ ] Список отсортирован по идентификатору.

## 3. Выбор интерфейса и открытие

- [ ] Взять имя реального интерфейса из пункта 2 и открыть захват
      **обычным пользователем** (с выданными на шапе 1 правами):

      from cybertraffic_analyzer.infrastructure.capture.live_source_linux import (
          LinuxLiveSource,
      )
      source = LinuxLiveSource("eth0")
      print(source.capabilities())   # kind=LIVE, reports_driver_drops=True
      meta = source.open()
      print(meta)

- [ ] `capabilities()` доступен **до** `open()`; `reports_driver_drops=True`
      (с libpcap) и `supports_pacing=False`.
- [ ] Метаданные: `kind=LIVE`, `source_ref` = имя интерфейса,
      `link_layer=ethernet` (для `lo` — `loopback`), файловые поля пусты
      (`file_name=""`, `file_bytes=0`, `file_sha256=""`).
- [ ] Повторный `open()` без `close()` → `CaptureError` («уже открыт»).
- [ ] На интерфейсе `docker0`/`tun*` возможен `link_layer=linux_sll`
      (LINKTYPE 113) — это корректно, а не ошибка.

## 4. Реальные кадры: чтение партиями

- [ ] Создать трафик (например, `ping -i 0.2 <шлюз>` во втором окне) и читать:

      batch = source.read_batch(max_frames=20, timeout_s=5.0)
      print(len(batch.frames), batch.eof)
      for frame in batch.frames:
          print(frame.seq, frame.captured_at_us, frame.link_layer,
                len(frame.payload), frame.truncated)

- [ ] Кадры приходят (`len(frames) > 0`), `eof is False` — всегда.
- [ ] Номера `seq` начинаются с 0 и строго возрастают; при нескольких
      последовательных `read_batch` нумерация продолжается, а не сбрасывается.
- [ ] `captured_at_us` — микросекунды UNIX:
      `datetime.fromtimestamp(frame.captured_at_us / 1e6)` даёт текущее время.
- [ ] `len(payload)` совпадает с длиной кадра в tcpdump/Wireshark для того
      же пакета.
- [ ] `truncated is False` у всех кадров (известное ограничение §11 отчёта
      шага 6: scapy 2.6.1 не отдаёт caplen для live; при snaplen=MTU обрезка
      на обычных сетях маловероятна).
- [ ] При отсутствии трафика `read_batch` возвращает **пустую** партию по
    истечении `timeout_s` — без исключения; ожидание не превышает
    `timeout_s` более чем на ~0,2 с.
- [ ] `max_frames` соблюдается строго: при активном трафике партия никогда
      не больше запрошенного.

## 5. Статистика и раздельный учёт потерь

- [ ] После чтения:

      stats = source.statistics()
      print(stats)

- [ ] `frames_received` равно числу реально переданных кадров (сумма по
      всем партиям) — не суммы «принято+отброшено».
- [ ] `frames_dropped_driver` — значение `ps_drop` libpcap (обычно 0 при
      слабом трафике); сравнить с `tcpdump`-статистикой (`tcpdump -i eth0
      -s 0 -w /dev/null` и итоговый отчёт) — порядок величин сходится.
- [ ] `frames_dropped_queue == 0` и `decode_errors == 0` — на шаге 7 всегда
      (очередь приложения — M10, декодер считает вызывающая сторона).
- [ ] Счётчик потерь монотонен: повторный `statistics()` не меньше прежнего.
- [ ] На драйверах, где `ps_ifdrop` не заполняется, потерь «из воздуха» не
    появляется — адаптер читает только `ps_drop` и никогда не суммирует
    `ps_ifdrop` (двойной счёт запрещён).

## 6. Остановка и закрытие

- [ ] Запустить чтение в ожидающем режиме (трафик выключен, `timeout_s=30`)
      из рабочего потока и вызвать `close()` из основного: ожидающий
      `read_batch` обязан вернуться **без исключения** пустой партицией
      много быстрее `timeout_s` (внутренний таймаут libpcap — 100 мс,
      готовность через `pcap_get_selectable_fd`).
- [ ] `close()` идемпотенен: повторный вызов — без исключения; сокет
      закрыт один раз (нет утечки FD: `ls /proc/<pid>/fd | wc -l` до и после
      цикла open/close не растёт).
- [ ] После `close()` `statistics()` возвращает последние достоверные
      значения (драйвер уже не опрашивается).
- [ ] После `close()` `read_batch` → `CaptureError` («не открыт»);
      повторное `open()` работает, нумерация `seq` начинается с 0.

## 7. Недостаточные права (без CAP_NET_RAW)

- [ ] Права НЕ выданы (шаг 1 пропущен), обычный пользователь:

      LinuxLiveSource("eth0").open()

- [ ] Ожидается `PlatformCapabilityError` с русским текстом про `CAP_NET_RAW`
      и инструкцией `setcap`/группа `pcap` — не `OSError`, не «тихий» пустой
      захват, **не предложение sudo/root**.
- [ ] Приложение не пыталось повысить права самостоятельно.
- [ ] Исходный объект при этом не «полуоткрыт»: `read_batch` после отказа →
      `CaptureError` («не открыт»), повторный `open()` не требует `close()`.

## 8. Отсутствие libpcap

- [ ] На машине без `libpcap.so` (`ldconfig -p | grep libpcap` пусто):
      `conf.use_pcap is False`; `available_interfaces()` работает (нативный
      поставщик scapy; у всех `is_up=False`);
      `capabilities().reports_driver_drops is False`; `open()` →
      `PlatformCapabilityError` с инструкцией установить libpcap —
      **не** `ImportError` наружу.
- [ ] Наличие Scapy при отсутствии libpcap не считается готовностью к
      захвату — этот пункт подтверждает различие двух зависимостей.

## 9. Отключение интерфейса во время захвата

- [ ] Во время чтения (`read_batch` в цикле) отключить интерфейс
      (`sudo ip link set eth0 down` или вынуть кабель):
      пустая партия + проба статистики → `CaptureError` («Статистика
      драйвера… недоступна») — захват объявлен сорванным, а не «тихо»
      вернувшим `eof=True`.
- [ ] После восстановления интерфейса повторный `open()` → `close()`
      работает, счётчики нового открытия начинаются с нуля по `seq`.

## 10. Нерабочая платформа (регрессия машины разработки)

- [ ] На Windows/macOS: `LinuxLiveSource("eth0")` и
      `available_interfaces()` → `PlatformCapabilityError` с русским текстом
      («реализован только для Linux… план §5.4») — проверяется и в юнит-тестах
      нативно (план §10).

---

Отметить дату, дистрибутив и версию libpcap, вывод `conf.use_pcap` и способ
выдачи прав под чеклистом после прохождения. Провал любого пункта — дефект
шага 7, а не «особенность среды».
