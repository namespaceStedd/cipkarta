package namespace.stedd.mifare.ultralight;

import namespace.stedd.data.type.ExoCollection;
import namespace.stedd.data.type.ExoNumber;
import namespace.stedd.mifare.CmdSystem;
import namespace.stedd.mifare.MifareReader;

import static namespace.stedd.mifare.ultralight.MifareUltraLightCommand.*;

/**
 * Обмен данными с картой Mifare UltraLight (С).
 * @author Namespace Stedd
 */
public class MifareUltraLightControl extends CmdSystem {

    /**
     * Создание центра обмена данными с картой Mifare UltraLight (С).
     * @author Namespace Stedd
     * @param reader считыватель Mifare.
     */
    public MifareUltraLightControl(MifareReader reader) {
        super(reader);
    }

    /**
     * Чтение одной страницы (устарела).
     * @author Namespace Stedd
     * @param addr номер страницы
     * @return прочитанные данные
     */
    @Deprecated
    public byte[] onePageRead(byte addr) {
        return this.getData(MifareUltralightOnePageRead, addr);
    }

    /**
     * Чтение четырёх страниц.
     * @author Namespace Stedd
     * @param addr номер страницы
     * @return прочитанные данные
     */
    public byte[] read(byte addr) {
        return this.getData(MifareUltralightRead, addr);
    }

    /**
     * Запись страницы.
     * @author Namespace Stedd
     * @param addr номер страницы
     * @param data записываемые данные
     * @return успех записи
     */
    public boolean write(byte addr, byte[] data) {
        return this.applied(MifareUltralightWrite, ExoCollection.mergeArrays(addr, data));
    }

    /**
     * Запись ключа аутентификации.
     * @author Namespace Stedd
     * @param keyFlashAddress адрес блока во flash-памяти считывателя (0..239),
     *                        откуда следует взять ключ для записи в карту
     * @return успех записи
     */
    public boolean writeKey(byte[] keyFlashAddress) {
        keyFlashAddress = ExoCollection.leadToLength(2, keyFlashAddress);
        // TODO: Range.OutOfBounds
        short addr = ExoNumber.toShort(keyFlashAddress[0], keyFlashAddress[1]);
        if (addr < 0 || 239 < addr) {
            return false;
        }
        return this.applied(MifareUltralightCWriteKey, keyFlashAddress);
    }

    /**
     * Аутентификация карты.
     * @author Namespace Stedd
     * @param keyFlashAddress адрес блока во flash-памяти считывателя (0..239),
     *                        откуда следует взять ключ для аутентификации
     * @return успех аутентификации
     */
    public boolean authenticate(byte[] keyFlashAddress) {
        keyFlashAddress = ExoCollection.leadToLength(2, keyFlashAddress);
        // TODO: Range.OutOfBounds
        short addr = ExoNumber.toShort(keyFlashAddress[0], keyFlashAddress[1]);
        if (addr < 0 || 239 < addr) {
            return false;
        }
        return this.applied(MifareUltralightCAuthenticate, keyFlashAddress);
    }

}
