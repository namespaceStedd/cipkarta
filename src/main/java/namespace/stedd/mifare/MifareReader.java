package namespace.stedd.mifare;

import namespace.stedd.data.cincout.OutputSystem;
import namespace.stedd.mifare.reader.ReaderControl;
import namespace.stedd.mifare.reader.ReaderState;
import namespace.stedd.mifare.type.EmFieldMode;
import namespace.stedd.zelezne.UsbDevice;
import org.usb4java.LibUsb;

/**
 * Считыватель Mifare.
 * @author Namespace Stedd
 */
public class MifareReader extends UsbDevice {

    /**
     * Вендор-идентификатор считывателя Mifare.
     */
    public static final short vendorId = (short) 0xc251;

    /**
     * Идентификатор продукта считывателя Mifare.
     */
    public static final short productId = (short) 0x130a;

    /**
     * Состояние считывателя.
     */
    public ReaderState state = new ReaderState((short) 0);

    /**
     * Серийный номер считывателя Mifare.
     */
    private byte[] serialNumber = new byte[4];

    /**
     * Версия считывателя.
     */
    private byte[] version = new byte[6];

    /**
     * Адрес устройства.
     */
    private byte deviceAddress = (byte) 0x00;

    /**
     * Уникальный идентификатор считывателя.
     */
    private byte[] readerId = new byte[16];

    /**
     * Управление считывателем.
     */
    private final ReaderControl readerControl;

    /**
     * Создание считывателя Mifare.
     * @author Namespace Stedd
     */
    public MifareReader() {
        super(vendorId, productId, OutputSystem.EMPTY, (byte) -126, LibUsb.RECIPIENT_ENDPOINT);
        this.readerControl = new ReaderControl(this);
    }

    /**
     * Создание считывателя Mifare.
     * @author Namespace Stedd
     * @param outputSystem система вывода информации
     */
    public MifareReader(OutputSystem outputSystem) {
        super(vendorId, productId, outputSystem, (byte) -126, LibUsb.RECIPIENT_ENDPOINT);
        this.readerControl = new ReaderControl(this);
    }

    /**
     * Создание считывателя Mifare.
     * @author Namespace Stedd
     * @return считыватель Mifare
     */
    public static MifareReader create() {
        return new MifareReader();
    }

    /**
     * Создание считывателя Mifare.
     * @author Namespace Stedd
     * @param outputSystem система вывода информации
     * @return считыватель Mifare
     */
    public static MifareReader create(OutputSystem outputSystem) {
        return new MifareReader(outputSystem);
    }

    /**
     * Настройка считывателя Mifare.
     * @author Namespace Stedd
     * @param emFieldMode тип карты: 0 - ISO14443A; 1 - ISO14443B
     * @param receivingSpeed устанавливаемая скорость приёма в режимах ISO 14443
     *                       (поток данных от карты к считывателю)
     * @param sendingSpeed устанавливаемая скорость передачи в режимах ISO 14443
     *                     (поток данных от считывателя к карте)
     * @return успех настройки
     */
    public boolean configure(EmFieldMode emFieldMode, short receivingSpeed, short sendingSpeed) {
        // Гарантированное включение считывателя
        this.readerControl.mfrcOnGuaranteed();
        // Получение состояния считывателя
        this.state = this.readerControl.getState();
        // Получение серийного номера микросхемы-считывателя
        this.serialNumber = this.readerControl.getMfrcSerialNumber();
        // Получение версии считывателя
        this.version = this.readerControl.getMfrcVersion();
        // Получение адреса устройства
        this.deviceAddress = this.readerControl.readDeviceAddress();
        // Получение уникального идентификатора считывателя
        this.readerId = this.readerControl.getReaderID();
        // Сброс и переключение режима электромагнитного поля (RF)
        return this.readerControl.mfrcRfOffOn() &&
                this.readerControl.mfrcSetRfMode(emFieldMode, receivingSpeed, sendingSpeed);
    }

    /**
     * Получение управления считывателем.
     * @author Namespace Stedd
     * @return управление считывателем
     */
    public ReaderControl control() {
        return this.readerControl;
    }

    /**
     * Получение состояния считывателя.
     * @author Namespace Stedd
     * @return состояние считывателя
     */
    public ReaderState getState() {
        return this.state;
    }

    /**
     * Получение серийного номера считывателя Mifare.
     * @author Namespace Stedd
     * @return серийный номер считывателя Mifare
     */
    public byte[] getSerialNumber() {
        return this.serialNumber;
    }

    /**
     * Получение версии считывателя Mifare.
     * @author Namespace Stedd
     * @return версия считывателя Mifare
     */
    public byte[] getVersion() {
        return this.version;
    }

    /**
     * Получение адреса устройства.
     * @author Namespace Stedd
     * @return адрес устройства
     */
    public byte getDeviceAddress() {
        return this.deviceAddress;
    }

    /**
     * Получение уникального идентификатора считывателя.
     * @author Namespace Stedd
     * @return уникальный идентификатор считывателя
     */
    public byte[] getReaderId() {
        return this.readerId;
    }

    /**
     * Отправка запроса на считыватель.
     * @author Namespace Stedd
     * @param request отправляемый запрос
     * @return результат отправки запроса
     */
    public boolean sendRequest(byte... request) {
        return super.write(MifareCmd.wrap(request));
    }

    /**
     * Получение ответа считывателя на запрос.
     * @author Namespace Stedd
     * @param request отправляемый запрос
     * @return получаемый ответ
     */
    public byte[] receiveResponse(byte... request) {
        return this.sendRequest(request) ? MifareCmd.unwrap(super.read()) : new byte[0];
    }

    /**
     * Перезагрузка считывателя.
     * @author Namespace Stedd
     * @return успещность перезагрузки считывателя
     */
    public boolean restart() {
        // TODO: Need To Restart Parent?
        return this.readerControl.readerRestart(this.readerId);
    }

    /**
     * Закрытие интерфейса USB.
     * @author Namespace Stedd
     */
    @Override
    public void close() {
        // Выключение микросхемы-считывателя
        this.readerControl.mfrcOffGuaranteed();
        // Закрытие интерфейса USB
        super.close();
    }

}
