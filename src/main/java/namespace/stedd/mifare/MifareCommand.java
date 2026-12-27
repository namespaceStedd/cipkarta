package namespace.stedd.mifare;

import namespace.stedd.data.adapter.Notify;
import namespace.stedd.data.type.ExoNumber;

/**
 * Перечисление всевозможных команд по управлению картами и считывателем Mifare.
 * @author Namespace Stedd
 */
public enum MifareCommand implements MifareCmd {

    /**
     * Выключение микросхемы-считывателя.
     */
    Mfrc_Off(0x04, 1),

    /**
     * Подача звукового сигнала.
     */
    Sound(0x05, 1),

    /**
     * Управление светодиодом.
     */
    Led(0x07, 1),

    /**
     * Выдача состояния считывателя.
     */
    GetState(0x0e, 3),

    /**
     * Изменение скорости обмена по COM-порту.
     * <br>
     * После успешного выполнения команды необходимо закрыть COM-порт
     * компьютера и снова открыть его на новой скорости.
     * <br>
     * Если требуется сохранить эту настройку в считывателе, чтобы после
     * отключения питания он снова запускался на установленной скорости,
     * необходимо выполнить команду 69 00 00.
     * <br>
     * TODO: 69 ?
     */
    @Notify("Данная команда используется только для интерфейсов RS232 и RS485.")
    UARTBaudrate(0x0f, 1),

    /**
     * Инициализация микросхемы-считывателя.
     * <br>
     * Поскольку при включении питания считывателя микросхема-считыватель
     * выключена, то перед началом работы со считывателем должна быть выдана
     * команда 0x10 (если ответ отличен от нуля, команду необходимо повторить,
     * иначе дальнейшая работа со считывателем невозможна).
     */
    Mfrc_On(0x10, 1),

    /**
     * Активация устройства ISO18092.
     */
    NFC663_ActivateCard(0x11, 3, DataInfo.ofDynamic(2, 2)),

    /**
     * Отмена выбора ISO18092.
     */
    NFC663_Deselect(0x12, 1),

    /**
     * Обмен ISO18092.
     */
    NFC663_Exchange(0x13, 3, DataInfo.ofDynamic(2, 2)),

    /**
     * Аутентификация ключом, заданным в команде.
     */
    MifareStandard_AuthKeyDirect(0x14, 1),

    /**
     * Аутентификация ключом, находящимся в EEPROM считывателя.
     */
    MifareStandard_AuthE2(0x15, 1),

    /**
     * Кодирование ключа (обратная совместимость).
     */
    MifareStandard_HostCodeKey(0x16, 13),

    /**
     * Запись ключа в EEPROM считывателя.
     */
    MifareStandard_WriteKeyToE2(0x17, 1),

    /**
     * Аутентификация ключом, заданным в команде (обратная совместимость).
     */
    MifareStandard_AuthKey(0x18, 1),

    /**
     * Чтение блока (четырёх страниц).
     */
    Mifare_Read(0x19, 17),

    /**
     * Запись блока.
     */
    MifareStandard_Write(0x1a, 1),

    /**
     * Операция Value.
     */
    MifareStandard_Value(0x1b, 1),

    /**
     * Персонализация UID.
     */
    MifareStandardEV1_PersonalizeUid(0x1c, 1),

    /**
     * Перевод активной карты типа A в состояние Halt.
     */
    Halt_A(0x1d, 1),

    /**
     * Запись страницы.
     */
    MifareUltralight_Write(0x1e, 1),

    /**
     * Проверка присутствия ISO18092.
     */
    NFC663_PresenceCheck(0x1f, 1),

    /**
     * Сброс/выключение электромагнитного поля (RF).
     * <br>
     * RF выключается, а затем, если Time period отличен от нуля, выжидается пауза
     * размером (Time period) мс, после чего RF включается снова.
     */
    Mfrc_RfOffOn(0x20, 1),

    /**
     * Выдача серийного номера микросхемы-считывателя.
     */
    GetMfrcSerialNumber(0x22, 5),

    /**
     * Чтение заданного количества байт из указанного адреса EEPROM.
     */
    NFC663_E2Read(0x23, 1, DataInfo.ofDynamic(2, 0)),

    /**
     * Запись одного байта данных в указанный адрес EEPROM.
     */
    NFC663_E2Write(0x24, 1),

    /**
     * Чтение одной страницы (устарела).
     */
    @Deprecated
    MifareUltralight_OnePageRead(0x25, 5),

    /**
     * Изменение нагрузки антенны карт.
     */
    MifareStandardEV1_SetLoadModulationType(0x26, 1),

    /**
     * Чтение серийного номера (NFCID3).
     */
    NFC663_GetSerialNo(0x28, 11),

    /**
     * Запись нескольких байт данных в указанную страницу EEPROM.
     */
    NFC663_E2WritePage(0x2a, 1),

    /**
     * Активировать режим T=CL:
     * получение доступных скоростей и установка скорости работы с картой.
     */
    ISO14443_A4_Activate(0x2b, 3, DataInfo.ofDynamic(2, 2)),

    /**
     * Запись ключа аутентификации.
     */
    MifareUltralightC_WriteKey(0x2c, 1),

    /**
     * Аутентификация карты.
     */
    MifareUltralightC_Authenticate(0x2d, 1),

    /**
     * Выполнение аутентификации карты Mifare Ultralight C.
     */
    SAM_MifareUltralightC_Authenticate(0x2e, 3),

    /**
     * Смена ключей карты Mifare Ultralight C.
     */
    SAM_MifareUltralightC_WriteKey(0x2f, 3),

    /**
     * Инвентаризация меток 15693.
     */
    FindAllTags_15693(0x30, 3, DataInfo.ofDynamic(2, 2)),

    /**
     * Единичная инвентаризация меток.
     */
    Inventory_15693(0x31, 3, DataInfo.ofDynamic(2, 2)),

    /**
     * Перевод метки 15693 в состояние QUIET.
     */
    StayQuiet_15693(0x32, 1),

    /**
     * Запрос атрибутов ISO18092.
     */
    NFC663_AttributeRequest(0x33, 3, DataInfo.ofDynamic(2, 2)),

    /**
     * Выбор параметров ISO18092.
     */
    NFC663_ParameterSelect(0x34, 1),

    /**
     * Вход в режим T=CL и чтение информации ATS из карты.
     */
    ISO14443_A4_RATS(0x35, 3, DataInfo.ofDynamic(2, 2)),

    /**
     * Установка протокола и параметров работы с картой по протоколу T=CL.
     */
    ISO14443_A4_PPS(0x36, 1),

    /**
     * Управление выходными линиями.
     * <br><br>
     * На плате расположены три контакта с надписями:
     * <ul>
     *     <li>"Out-" - может быть подключен к земле считывателя;</li>
     *     <li>"Out+" - может быть подключен к +5В;</li>
     *     <li>"T перевернутое" - земля считывателя.</li>
     * </ul>
     * При подаче питания (по умолчанию) Out- и Out+ не подключены.
     * <br><br>
     * Примечание:
     * <br> При питании от USB ограничение на общее потребление тока считывателем 300 мА.
     * <br> На контакт Out+ при полной нагрузке считывателя остается не более 150 мА.
     */
    Switches(0x37, 1),

    /**
     * Сброс протокола ISO18092.
     */
    NFC663_ResetProtocol(0x40, 1),

    /**
     * Установка конфигурации.
     */
    NFC663_SetConfig(0x41, 1),

    /**
     * Чтение конфигурации.
     */
    NFC663_GetConfig(0x42, 3),

    /**
     * Активация карты типа A, находящейся в состоянии Idle.
     */
    ActivateIdle_A(0x43, 5, DataInfo.ofDynamic(5, 1)),

    /**
     * Активация карты типа A, находящейся в состоянии Halt.
     */
    ActivateWakeup_A(0x44, 4),

    /**
     * Настраиваемый обмен с картой.
     */
    MifareStandard_CustomExchange(0x46, 4, DataInfo.ofDynamic(3, 2)),

    /**
     * Обмен в режиме T=CL.
     */
    ISO14443_4_Exchange(0x47, 3, DataInfo.ofDynamic(2, 2)),

    /**
     * Непосредственный обмен с картой.
     */
    DirectIO_Card(0x48, 3, DataInfo.ofDynamic(2, 2)),

    /**
     * Переключение режима электромагнитного поля (RF).
     */
    Mfrc_SetRfMode(0x51, 1),

    /**
     * Установка параметров протокола в данном сеансе связи с картой типа В.
     */
    Attrib_B(0x54, 2, DataInfo.ofDynamic(2, 1)),

    /**
     * Перевод активной карты типа B в состояние Halt.
     */
    Halt_B(0x55, 1),

    /**
     * Активация карт типа B, находящихся в состоянии Idle.
     */
    ActivateIdle_B(0x56, 1, DataInfo.ofDynamic(2, 11, false)),

    /**
     * Активация карт типа B, находящихся в состоянии Halt.
     */
    ActivateWakeup_B(0x57, 1, DataInfo.ofDynamic(2, 11, false)),

    /**
     * Halt для карты ISO14443A через SAM.
     */
    SAM_HaltA(0x5850, 1, DataInfo.ofDynamic(2, 0)),

    /**
     * Выдача уникального идентификатора считывателя.
     */
    GetReaderID(0x5858, 17),

    /**
     * Перезагрузка считывателя.
     */
    ReaderRestart(0x5877, 1),

    /**
     * Выдача версии считывателя.
     */
    GetMfrcVersion(0x64, 7),

    /**
     * Работа с конфигурацией считывателя.
     * // TODO: LODL User Case
     */
    ReaderConfig(0x68, 1, DataInfo.ofDynamic(2, 0, false)),

    /**
     * Проверка заполнения блока flash-памяти считывателя.
     */
    CheckFlashValueFilled(0x6e, 1),

    /**
     * (Сброс) аутентификация считывателя.
     * <br>
     * Команда выполняет (сброс) аутентификацию считывателя и установку режима
     * (открытого) шифрованного обмена данными между считывателем и хостом.
     * <br>
     // TODO: It's too long time to programming this, let's try letter...
     */
    CryptoAuthenticateReader(0x6f, 1, DataInfo.ofDynamic(1, 0, false)),

    /**
     * Очистка flash-памяти с ключами.
     */
    EraseFlash(0x70, 1),

    /**
     * Комплексная активация карт ISO 14443-A и ISO 14443-B из состояния IDLE.
     * // TODO: Multiple LODL Logic?
     */
    ISO14443_ActivateEx(0x75, 1, DataInfo.ofDynamic(0, 0, false)),

    /**
     * Запись адреса устройства.
     */
    @Notify("Данная команда используется только для интерфейса RS485.")
    WriteDeviceAddress(0x77, 1),

    /**
     * Запись во flash-память блока с ключом.
     */
    WriteFlashValue(0x79, 1),

    /**
     * Чтение адреса устройства.
     * <br>
     * Эта команда используется для определения «потерянного» адреса
     * считывателя. На шине RS485 оставляют один считыватель и выдают эту команду
     * по адресу 0.
     * <br>
     */
    @Notify("Данная команда используется только для интерфейса RS485.")
    ReadDeviceAddress(0x7a, 2),

    /**
     * Непосредственный обмен с TDA.
     * Отправляет команду в формате ALPARI на микросхему TDA8029.
     */
    TDA8029_Exchange(0x85, 3, DataInfo.ofDynamic(2, 2)),

    /**
     * Сброс TDA.
     * Выполняет перезапуск микросхемы.
     */
    TDA8029_Reset(0x86ba, 1),

    /**
     * Управление аутентификацией.
     */
    MifarePlus_Authenticate(0xa0, 1),

    /**
     * Прибавление значения.
     */
    MifarePlus_Increment(0xa1b0, 1),

    /**
     * Вычитание значения.
     */
    MifarePlus_Decrement(0xa1b2, 1),

    /**
     * Запись данных из буфера переноса в блок.
     */
    MifarePlus_Transfer(0xa1b4, 1),

    /**
     * Прибавление значения с последующей записью данных из буфера переноса в блок.
     */
    MifarePlus_IncrementTransfer(0xa1b6, 1),

    /**
     * Вычитание значения с последующей записью данных из буфера переноса в блок.
     */
    MifarePlus_DecrementTransfer(0xa1b8, 1),

    /**
     * Запись данных блока значения в буфер переноса.
     */
    MifarePlus_Restore(0xa1c2, 1),

    /**
     * Начальный и промежуточный запрос поддержки виртуальных карт.
     */
    MifarePlus_VirtualCardSupport(0xa200, 1),

    /**
     * Завершающий запрос поддержки виртуальных карт.
     */
    MifarePlus_VirtualCardSupportLast(0xa201, 17),

    /**
     * Снятие выбора виртуальной карты.
     */
    MifarePlus_VirtualCardDeselect(0xa300, 1),

    /**
     * Выбор виртуальной карты.
     */
    MifarePlus_VirtualCardSelect(0xa301, 1),

    /**
     * Чтение данных.
     */
    MifarePlus_ReadData(0xa4, 3, DataInfo.ofDynamic(2, 2)),

    /**
     * Запись данных.
     */
    MifarePlus_WriteData(0xa5, 1),

    /**
     * Чтение нескольких блоков SL2.
     */
    MifarePlus_MultiBlockRead(0xa6, 3, DataInfo.ofDynamic(2, 2)),

    /**
     * Запись нескольких блоков SL2.
     */
    MifarePlus_MultiBlockWrite(0xa7, 1),

    /**
     * Запись данных персонализации в карту.
     */
    MifarePlus_WritePersoExplicit(0xa8, 1),

    /**
     * Поиск релейной атаки.
     */
    MifarePlus_ProximityCheck(0xa9, 1),

    /**
     * Персонализация карты.
     */
    MifarePlus_CommitPerso(0xaa, 1),

    /**
     * Выполнение аутентификации карты Mifare Classic.
     */
    SAM_Mifare_Authenticate(0xab, 3),

    /**
     * Чтение блока карты Mifare Classic.
     */
    SAM_Mifare_Read(0xac, 19),

    /**
     * Запись блока карты Mifare Classic.
     */
    SAM_Mifare_Write(0xad, 3),

    /**
     * Работа с блоком Value карты Mifare Classic.
     */
    SAM_Mifare_Value(0xae, 3),

    /**
     * Смена ключей карты Mifare Classic.
     */
    SAM_Mifare_ChangeKey(0xaf, 3),

    /**
     * Запросить текущее состояние холдеров.
     */
    @Notify("Работает только для считывателей с детектором контакта - c холдерами на отдельной плате!!!")
    ISO7816_GetHoldersInfo(0xb1, 5, DataInfo.ofDynamic(2, 0)),

    /**
     * Смена рабочего SAM-модуля / Смена рабочей контактной карты.
     */
    SAM_SetCurrentHolder(0xb2, 1, DataInfo.ofDynamic(2, 2)),

    /**
     * Получение номера рабочего SAM-модуля / Получение номера рабочей контактной карты.
     */
    SAM_GetCurrentHolder(0xb4, 2, DataInfo.ofDynamic(2, 0)),

    /**
     * Выполнение команды в формате APDU.
     */
    SAM_APDU(0xb6, 3, DataInfo.ofDynamic(2, 2)),

    /**
     * Выполнение сброса (рестарт) SAM / Выполнение сброса (рестарт) контактной карты.
     */
    SAM_ResetKillAuth(0xba, 1, DataInfo.ofDynamic(2, 0)),

    /**
     * Верификация пароля.
     */
    MifareUltralightEV1_AuthenticatePassword(0xc41b, 3),

    /**
     * Чтение четырёх страниц.
     */
    MifareUltralightEV1_Read(0xc430, 17),

    /**
     * Прочитать значение счётчика.
     */
    MifareUltralightEV1_ReadCounter(0xc439, 4),

    /**
     * Чтение диапазона страниц.
     */
    MifareUltralightEV1_ReadFast(0xc43a, 3, DataInfo.ofDynamic(2, 2)),

    /**
     * Прочитать подпись ECC.
     */
    MifareUltralightEV1_ReadSignature(0xc43c, 33),

    /**
     * Проверка события разрыва (Check if a tearing event).
     */
    MifareUltralightEV1_CheckTearingEvent(0xc43e, 2),

    /**
     * Заключительный запрос поддержки виртуальных карт.
     */
    MifareUltralightEV1_VirtualCardSupportLast(0xc44b, 2),

    /**
     * Чтение версии карты.
     */
    MifareUltralightEV1_GetVersion(0xc460, 9),

    /**
     * Запись страницы.
     */
    MifareUltralightEV1_Write(0xc4a2, 1),

    /**
     * Увеличить значение счётчика.
     */
    MifareUltralightEV1_IncrementCounter(0xc4a5, 1),

    /**
     * Управление аутентификацией с ключом в команде.
     */
    MifarePlusEV1_AuthenticateDirect(0xe82d, 13),

    /**
     * Чтение данных.
     */
    MifarePlusEV1_ReadData(0xe830, 3, DataInfo.ofDynamic(2, 2)),

    /**
     * Вычитать подпись карты.
     */
    MifarePlusEV1_ReadSignature(0xe83c, 57),

    /**
     * Смена типа идентификатора карты Mifare Classic EV1.
     */
    MifarePlusEV1_MFPersonalizeUID(0xe840, 1),

    /**
     * Конфигурация карты в SL1.
     */
    MifarePlusEV1_SetConfigSL1(0xe844, 1),

    /**
     * Завершающий запрос поддержки виртуальных карт.
     */
    MifarePlusEV1_VirtualCardSupportLastISOL3(0xe84b, 2),

    /**
     * Чтение версии карты.
     */
    MifarePlusEV1_GetVersion(0xe860, 29),

    /**
     * Управление аутентификацией.
     */
    MifarePlusEV1_Authenticate(0xe872, 13),

    /**
     * Аутентификация переключения сектора.
     */
    MifarePlusEV1_AuthenticateSectorSwitch(0xe87a, 1),

    /**
     * Выбор карты ISO, внешняя аутентификация.
     */
    MifarePlusEV1_ISOSelectExternalAuthenticate(0xe882, 3, DataInfo.ofDynamic(2, 2)),

    /**
     * Запись данных.
     */
    MifarePlusEV1_WriteData(0xe8a0, 13),

    /**
     * Выбор карты ISO.
     */
    MifarePlusEV1_ISOSelect(0xe8a4, 3, DataInfo.ofDynamic(2, 2)),

    /**
     * Запись данных персонализации в карту.
     */
    MifarePlusEV1_WritePerso(0xe8a8, 1),

    /**
     * Персонализация карты.
     */
    MifarePlusEV1_CommitPerso(0xe8aa, 1),

    /**
     * Прибавление значения.
     */
    MifarePlusEV1_Increment(0xe8b0, 1),

    /**
     * Вычитание значения.
     */
    MifarePlusEV1_Decrement(0xe8b2, 1),

    /**
     * Запись данных из буфера переноса в блок.
     */
    MifarePlusEV1_Transfer(0xe8b4, 13),

    /**
     * Прибавление значения с последующей записью данных из буфера переноса в блок.
     */
    MifarePlusEV1_IncrementTransfer(0xe8b6, 13),

    /**
     * Вычитание значения с последующей записью данных из буфера переноса в блок.
     */
    MifarePlusEV1_DecrementTransfer(0xe8b8, 13),

    /**
     * Запись данных блока значения в буфер переноса.
     */
    MifarePlusEV1_Restore(0xe8c2, 1),

    /**
     * Установка идентификатора считывателя.
     */
    MifarePlusEV1_CommitReaderID(0xe8c8, 17),

    /**
     * Поиск релейной атаки.
     */
    MifarePlusEV1_ProximityCheck(0xe8f2, 1),

    /**
     * Управление аутентификацией с ключом в команде.
     */
    MifarePlus_AuthenticateDirect(0xe92d, 1),

    /**
     * Управление аутентификацией.
     */
    SAM_MifarePlus_Authenticate(0xf0, 3),

    /**
     * Управление значениями, записанными в блоках.
     */
    SAM_MifarePlus_Value(0xf1, 3),

    /**
     * Запрос поддержки виртуальных карт.
     */
    SAM_MifarePlus_VirtualCardSupport(0xf2, 14),

    /**
     * Выбор виртуальной карты.
     */
    SAM_MifarePlus_VirtualCardSelect(0xf3, 3),

    /**
     * Чтение данных.
     */
    SAM_MifarePlus_ReadData(0xf4, 5, DataInfo.ofDynamic(4, 2)),

    /**
     * Запись данных.
     */
    SAM_MifarePlus_WriteData(0xf5, 3),

    /**
     * Чтение нескольких блоков SL2.
     */
    SAM_MifarePlus_MultiBlockRead(0xf6, 5, DataInfo.ofDynamic(4, 2)),

    /**
     * Запись нескольких блоков SL2.
     */
    SAM_MifarePlus_MultiBlockWrite(0xf7, 3),

    /**
     * Запись данных персонализации в карту.
     */
    SAM_MifarePlus_WritePerso(0xf8, 3),

    /**
     * Поиск релейной атаки.
     */
    SAM_MifarePlus_ProximityCheck(0xf9, 3),

    /**
     * Персонализация карты.
     */
    SAM_MifarePlus_CommitPerso(0xfa, 3),

    /**
     * Смена ключа.
     */
    SAM_MifarePlus_ChangeKey(0xfd, 3),

    ;

    /**
     * Адрес регистра команды.
     */
    private final byte[] address;

    /**
     * Получаемое количество байт полезной нагрузки.
     */
    private final int responseDataLength;

    /**
     * Информация о данных ответа.
     */
    private final DataInfo dataInfo;

    /**
     * Создание команды по управлению картами и считывателем Mifare.
     * @author Namespace Stedd
     * @param address адрес регистра команды
     * @param responseDataLength получаемое количество байт полезной нагрузки
     */
    MifareCommand(int address, int responseDataLength) {
        this.address = ExoNumber.toByteArray(address, true);
        this.responseDataLength = responseDataLength;
        this.dataInfo = DataInfo.ofStatic();
    }

    /**
     * Создание команды по управлению картами и считывателем Mifare.
     * @author Namespace Stedd
     * @param address адрес регистра команды
     * @param responseDataLength получаемое количество байт полезной нагрузки
     * @param dataInfo информация о данных ответа
     */
    MifareCommand(int address, int responseDataLength, DataInfo dataInfo) {
        this.address = ExoNumber.toByteArray(address, true);
        this.responseDataLength = responseDataLength;
        this.dataInfo = dataInfo;
    }

    /**
     * Получение типа ответа.
     * @author Namespace Stedd
     * @return тип ответа
     */
    @Override
    public AnswerType getAnswerType() {
        return this.dataInfo.getType();
    }

    /**
     * Получение адреса регистра команды.
     * @author Namespace Stedd
     * @return адрес регистра команды
     */
    @Override
    public byte[] getAddress() {
        return this.address;
    }

    /**
     * Получение получаемого количества байт полезной нагрузки.
     * @author Namespace Stedd
     * @return получаемое количество байт полезной нагрузки
     */
    @Override
    public int getResponseDataLength() {
        return this.responseDataLength;
    }

    /**
     * Получение информации о данных ответа.
     * @author Namespace Stedd
     * @return информация о данных ответа
     */
    @Override
    public DataInfo getDataInfo() {
        return this.dataInfo;
    }

}
