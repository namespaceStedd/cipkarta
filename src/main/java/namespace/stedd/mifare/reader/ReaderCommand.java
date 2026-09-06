package namespace.stedd.mifare.reader;

import namespace.stedd.data.adapter.Notify;
import namespace.stedd.mifare.MifareCmd;

import static namespace.stedd.mifare.MifareCmd.AnswerType.*;

/**
 * Перечисление команд по управлению считывателем.
 * @author Namespace Stedd
 */
public enum ReaderCommand implements MifareCmd {

    /**
     * Выключение микросхемы-считывателя.
     */
    MfrcOff(1, NOT_DYNAMIC, StaticLength, (byte) 0x04),

    /**
     * Подача звукового сигнала.
     */
    Sound(1, NOT_DYNAMIC, StaticLength, (byte) 0x05),

    /**
     * Управление светодиодом.
     */
    Led(1, NOT_DYNAMIC, StaticLength, (byte) 0x07),

    /**
     * Выдача состояния считывателя.
     */
    GetState(3, NOT_DYNAMIC, StaticLength, (byte) 0x0e),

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
    UARTBaudrate(1, NOT_DYNAMIC, StaticLength, (byte) 0x0f),

    /**
     * Инициализация микросхемы-считывателя.
     * <br>
     * Поскольку при включении питания считывателя микросхема-считыватель
     * выключена, то перед началом работы со считывателем должна быть выдана
     * команда 0x10 (если ответ отличен от нуля, команду необходимо повторить,
     * иначе дальнейшая работа со считывателем невозможна).
     */
    MfrcOn(1, NOT_DYNAMIC, StaticLength, (byte) 0x10),

    /**
     * Сброс/выключение электромагнитного поля (RF).
     * <br>
     * RF выключается, а затем, если Time period отличен от нуля, выжидается пауза
     * размером (Time period) мс, после чего RF включается снова.
     */
    MfrcRfOffOn(1, NOT_DYNAMIC, StaticLength, (byte) 0x20),

    /**
     * Выдача серийного номера микросхемы-считывателя.
     */
    GetMfrcSerialNumber(5, NOT_DYNAMIC, StaticLength, (byte) 0x22),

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
    Switches(1, NOT_DYNAMIC, StaticLength, (byte) 0x37),

    /**
     * Обмен в режиме T=CL.
     */
    ISO144434Exchange(3, DynamicDataInfo.of(2, 2), DynamicLength, (byte) 0x47),

    /**
     * Переключение режима электромагнитного поля (RF).
     */
    MfrcSetRfMode(1, NOT_DYNAMIC, StaticLength, (byte) 0x51),

    /**
     * Выдача версии считывателя.
     */
    GetMfrcVersion(7, NOT_DYNAMIC, StaticLength, (byte) 0x64),

    /**
     * Работа с конфигурацией считывателя.
     * // TODO: LODL User Case
     */
    ReaderConfig(1, DynamicDataInfo.of(2, 0, false), DynamicLength, (byte) 0x68),

    /**
     * Проверка заполнения блока flash-памяти считывателя.
     */
    CheckFlashValueFilled(1, NOT_DYNAMIC, StaticLength, (byte) 0x6e),

    /**
     * (Сброс) аутентификация считывателя.
     * <br>
     * Команда выполняет (сброс) аутентификацию считывателя и установку режима
     * (открытого) шифрованного обмена данными между считывателем и хостом.
     * <br>
     // TODO: It's too long time to programming this, let's try letter...
     */
    CryptoAuthenticateReader(1, DynamicDataInfo.of(1, 0, false), DynamicLength, (byte) 0x6f),

    /**
     * Очистка flash-памяти с ключами.
     */
    EraseFlash(1, NOT_DYNAMIC, StaticLength, (byte) 0x70),

    /**
     * Комплексная активация карт ISO 14443-A и ISO 14443-B из состояния IDLE.
     * // TODO: Multiple LODL Logic?
     */
    ISO14443ActivateEx(1, DynamicDataInfo.of(0, 0, false), DynamicLength, (byte) 0x75),

    /**
     * Запись адреса устройства.
     */
    @Notify("Данная команда используется только для интерфейса RS485.")
    WriteDeviceAddress(1, NOT_DYNAMIC, StaticLength, (byte) 0x77),

    /**
     * Запись во flash-память блока с ключом.
     */
    WriteFlashValue(1, NOT_DYNAMIC, StaticLength, (byte) 0x79),

    /**
     * Чтение адреса устройства.
     * <br>
     * Эта команда используется для определения «потерянного» адреса
     * считывателя. На шине RS485 оставляют один считыватель и выдают эту команду
     * по адресу 0.
     * <br>
     */
    @Notify("Данная команда используется только для интерфейса RS485.")
    ReadDeviceAddress(2, NOT_DYNAMIC, StaticLength, (byte) 0x7a),

    /**
     * Выдача уникального идентификатора считывателя.
     */
    GetReaderID(17, NOT_DYNAMIC, StaticLength, (byte) 0x58, (byte) 0x58),

    /**
     * Перезагрузка считывателя.
     */
    ReaderRestart(1, NOT_DYNAMIC, StaticLength, (byte) 0x58, (byte) 0x77),

    ;

    /**
     * Адрес регистра команды.
     */
    private final byte[] address;

    /**
     * Тип ответа.
     */
    private final AnswerType type;

    /**
     * Получаемое количество байт полезной нагрузки.
     */
    private final int responseDataLength;

    /**
     * Информация о динамических данных.
     */
    private final DynamicDataInfo dynamicDataInfo;

    /**
     * Создание команды по управлению считывателем.
     * @author Namespace Stedd
     * @param type тип ответа
     * @param dynamicDataInfo информация о динамических данных
     * @param responseDataLength получаемое количество байт полезной нагрузки
     * @param address адрес регистра команды
     */
    ReaderCommand(int responseDataLength, DynamicDataInfo dynamicDataInfo, AnswerType type, byte... address) {
        this.address = address;
        this.type = type;
        this.responseDataLength = responseDataLength;
        this.dynamicDataInfo = dynamicDataInfo;
    }

    /**
     * Получение типа ответа.
     * @author Namespace Stedd
     * @return тип ответа
     */
    @Override
    public AnswerType getAnswerType() {
        return this.type;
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
     * Получение информации о динамических данных.
     * @author Namespace Stedd
     * @return информация о динамических данных
     */
    @Override
    public DynamicDataInfo getDynamicDataInfo() {
        return this.dynamicDataInfo;
    }

    /**
     * Проверка корректности пришедшего ответа.
     * @author Namespace Stedd
     * @param response пришедший ответ
     * @return корректность пришедшего ответа
     */
    @Override
    public boolean isAnswerCorrect(byte... response) {
        return MifareCmd.isAnswerCorrect(this, response);
    }

}
