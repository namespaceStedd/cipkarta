package namespace.stedd.mifare.reader;

import namespace.stedd.data.adapter.Notify;
import namespace.stedd.data.type.ExoNumber;
import namespace.stedd.mifare.MifareCmd;

/**
 * Перечисление команд по управлению считывателем.
 * @author Namespace Stedd
 */
public enum ReaderCommand implements MifareCmd {

    /**
     * Выключение микросхемы-считывателя.
     */
    MfrcOff(0x04, 1),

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
    MfrcOn(0x10, 1),

    /**
     * Сброс/выключение электромагнитного поля (RF).
     * <br>
     * RF выключается, а затем, если Time period отличен от нуля, выжидается пауза
     * размером (Time period) мс, после чего RF включается снова.
     */
    MfrcRfOffOn(0x20, 1),

    /**
     * Выдача серийного номера микросхемы-считывателя.
     */
    GetMfrcSerialNumber(0x22, 5),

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
     * Обмен в режиме T=CL.
     */
    ISO144434Exchange(0x47, 3, DataInfo.ofDynamic(2, 2)),

    /**
     * Переключение режима электромагнитного поля (RF).
     */
    MfrcSetRfMode(0x51, 1),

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
    ISO14443ActivateEx(0x75, 1, DataInfo.ofDynamic(0, 0, false)),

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
     * Выдача уникального идентификатора считывателя.
     */
    GetReaderID(0x5858, 17),

    /**
     * Перезагрузка считывателя.
     */
    ReaderRestart(0x5877, 1),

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
     * Создание команды по управлению считывателем.
     * @author Namespace Stedd
     * @param address адрес регистра команды
     * @param responseDataLength получаемое количество байт полезной нагрузки
     */
    ReaderCommand(int address, int responseDataLength) {
        this.address = ExoNumber.toByteArray(address, true);
        this.responseDataLength = responseDataLength;
        this.dataInfo = DataInfo.ofStatic();
    }

    /**
     * Создание команды по управлению считывателем.
     * @author Namespace Stedd
     * @param address адрес регистра команды
     * @param responseDataLength получаемое количество байт полезной нагрузки
     * @param dataInfo данных ответа
     */
    ReaderCommand(int address, int responseDataLength, DataInfo dataInfo) {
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
