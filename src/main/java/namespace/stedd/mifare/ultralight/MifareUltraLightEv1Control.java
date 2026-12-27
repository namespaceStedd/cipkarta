package namespace.stedd.mifare.ultralight;

import namespace.stedd.data.type.ExoByte;
import namespace.stedd.data.type.ExoCollection;
import namespace.stedd.mifare.CmdSystem;
import namespace.stedd.mifare.MifareReader;

import static namespace.stedd.mifare.ultralight.MifareUltraLightEv1Command.*;

/**
 * Обмен данными с картой Mifare UltraLight EV1.
 * @author Namespace Stedd
 */
public class MifareUltraLightEv1Control extends CmdSystem {

    /**
     * Создание центра обмена данными с картой Mifare UltraLight EV1.
     * @author Namespace Stedd
     * @param reader считыватель Mifare.
     */
    public MifareUltraLightEv1Control(MifareReader reader) {
        super(reader);
    }

    /**
     * Верификация пароля.
     * @author Namespace Stedd
     * @param password пароль
     * @return подтверждение пароля
     */
    public byte[] authenticatePassword(byte[] password) {
        password = ExoCollection.leadToLength(4, password);
        return this.getData(MifareUltralightEV1AuthenticatePassword, password);
    }

    /**
     * Чтение четырёх страниц.
     * <ol>
     *     Пример: C4 30 00
     *     <li>Ответ: 00 04 C8 10 54 EA FC 38 80 AE 48 00 00 00 00 00 00 (clean)</li>
     *     <li>Ответ: 00 04 BD B6 87 32 AE 41 80 5D 48 F0 00 FF FF FF FC (in use)</li>
     * </ol>
     * @author Namespace Stedd
     * @param address номер страницы
     * @return прочитанные данные
     */
    public byte[] read(byte address) {
        return this.getData(MifareUltralightEV1Read, address);
    }

    /**
     * Прочитать значение счётчика.
     * @author Namespace Stedd
     * @param counterNumber номер счётчика: 0..2
     * @return значение счётчика LSB вперёд
     */
    public byte[] readCounter(int counterNumber) {
        counterNumber = Math.clamp(counterNumber, 0, 2);
        return this.getData(MifareUltralightEV1ReadCounter, (byte) counterNumber);
    }

    /**
     * Чтение диапазона страниц.
     * @author Namespace Stedd
     * @param pageStart номер начальной страницы
     * @param pageEnd номер конечной страницы
     * @return прочитанные данные
     */
    public byte[] readFast(int pageStart, int pageEnd) {
        return this.getDynamicDataOnly(MifareUltralightEV1ReadFast, (byte) pageStart, (byte) pageEnd);
    }

    /**
     * Прочитать подпись ECC.
     * @author Namespace Stedd
     * @return прочитанная подпись
     */
    public byte[] readSignature() {
        int address = 0x00;   // Зарезервировано
        return this.getData(MifareUltralightEV1ReadSignature, (byte) address);
    }

    /**
     * Проверка события разрыва (Check if a tearing event).
     * @author Namespace Stedd
     * @param counterNumber номер счётчика: 0..2
     * @return байт флагов
     */
    public byte checkTearingEvent(int counterNumber) {
        counterNumber = Math.clamp(counterNumber, 0, 2);
        return this.getByte(MifareUltralightEV1CheckTearingEvent, (byte) counterNumber);
    }

    /**
     * Заключительный запрос поддержки виртуальных карт.
     * @author Namespace Stedd
     * @param iid идентификатор инфраструктуры
     * @param pcdcaps характеристики считывателя
     * @return идентификатор типа виртуальной карты
     */
    public byte virtualCardSupportLast(byte[] iid, byte[] pcdcaps) {
        iid = ExoCollection.leadToLength(16, iid);
        pcdcaps = ExoCollection.leadToLength(4, pcdcaps);
        return this.getByte(MifareUltralightEV1VirtualCardSupportLast, ExoByte.mergeByteArrays(iid, pcdcaps));
    }

    /**
     * Чтение версии карты.
     * <ol>
     *     Пример: C4 60
     *     <li>Ответ: 00 00 04 03 01 01 00 0E 03 (128 bytes)</li>
     *     <li>Ответ: 00 00 04 03 03 01 00 0B 03 (48 bytes)</li>
     *     <li>Ответ: 00 00 34 21 01 01 00 0E 03 (Mikron)</li>
     * </ol>
     * @author Namespace Stedd
     * @return данные версии карты
     */
    public byte[] getVersion() {
        return this.getData(MifareUltralightEV1GetVersion);
    }

    /**
     * Запись страницы.
     * @author Namespace Stedd
     * @param address номер страницы
     * @param data записываемые данные
     * @return успех записи
     */
    public boolean write(byte address, byte[] data) {
        data = ExoCollection.leadToLength(4, data);
        return this.applied(MifareUltralightEV1Write, ExoCollection.mergeArrays(address, data));
    }

    /**
     * Увеличить значение счётчика.
     * @author Namespace Stedd
     * @param counterNumber номер счётчика: 0..2
     * @param value прибавляемое значение счётчика LSB вперед
     * @return успех увеличения
     */
    public boolean incrementCounter(int counterNumber, byte[] value) {
        counterNumber = Math.clamp(counterNumber, 0, 2);
        value = ExoCollection.leadToLength(3, value);
        return this.applied(MifareUltralightEV1IncrementCounter, ExoCollection.mergeArrays((byte) counterNumber, value));
    }

}
