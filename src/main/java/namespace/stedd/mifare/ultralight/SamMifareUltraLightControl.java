package namespace.stedd.mifare.ultralight;

import namespace.stedd.data.type.ExoCollection;
import namespace.stedd.mifare.CmdSystem;
import namespace.stedd.mifare.MifareReader;
import namespace.stedd.mifare.type.SamAnswer;

import static namespace.stedd.mifare.ultralight.SamMifareUltraLightCommand.*;

/**
 * Работа SAM-модуля с Mifare Ultralight C.
 * @author Namespace Stedd
 */
public class SamMifareUltraLightControl extends CmdSystem {

    /**
     * Создание центра работы SAM-модуля с Mifare Ultralight C.
     * @author Namespace Stedd
     * @param reader считыватель Mifare.
     */
    public SamMifareUltraLightControl(MifareReader reader) {
        super(reader);
    }

    /**
     * Выполнение аутентификации карты Mifare Ultralight C.
     * @author Namespace Stedd
     * @param lc логический канал от 0 до 3
     * @param keyNo номер Mifare-ключа в SAM-модуле от 1 до 127
     * @param keyVer версия Mifare-ключа в SAM-модуле от 0 до 255
     * @param uid уникальный номер карты
     * @return ответ при работе с SAM-модулем
     */
    public SamAnswer authenticateSam(byte lc, byte keyNo, byte keyVer, byte[] uid) {
        // Диверсификация (зарезервировано на будущее, установить в 0x00)
        byte rfu = 0x00;
        return this.getSamData(SAMMifareUltralightCAuthenticate, ExoCollection.mergeArrays(
                new byte[] { (byte) Math.clamp(lc, 0, 3), rfu, (byte) Math.clamp(keyNo, 0, 127), keyVer },
                ExoCollection.leadToLength(7, uid)
        ));
    }

    /**
     * Выполнение аутентификации карты Mifare Ultralight C.
     * @author Namespace Stedd
     * @param lc логический канал от 0 до 3
     * @param keyNo номер Mifare-ключа в SAM-модуле от 1 до 127
     * @param keyVer версия Mifare-ключа в SAM-модуле от 0 до 255
     * @param uid уникальный номер карты
     * @return успех аутентификации
     */
    public boolean authenticate(byte lc, byte keyNo, byte keyVer, byte[] uid) {
        return this.authenticateSam(lc, keyNo, keyVer, uid).isOk();
    }

    /**
     * Смена ключей карты Mifare Ultralight C.
     * @author Namespace Stedd
     * @param lc логический канал от 0 до 3
     * @param keyNo номер Mifare-ключа в SAM-модуле от 1 до 127
     * @param keyVer версия Mifare-ключа в SAM-модуле от 0 до 255
     * @param uid уникальный номер карты
     * @return ответ при работе с SAM-модулем
     */
    public SamAnswer writeKeySam(byte lc, byte keyNo, byte keyVer, byte[] uid) {
        // Диверсификация (зарезервировано на будущее, установить в 0x00)
        byte rfu = 0x00;
        return this.getSamData(SAMMifareUltralightCWriteKey, ExoCollection.mergeArrays(
                new byte[] { (byte) Math.clamp(lc, 0, 3), rfu, (byte) Math.clamp(keyNo, 0, 127), keyVer },
                ExoCollection.leadToLength(7, uid)
        ));
    }

    /**
     * Смена ключей карты Mifare Ultralight C.
     * @author Namespace Stedd
     * @param lc логический канал от 0 до 3
     * @param keyNo номер Mifare-ключа в SAM-модуле от 1 до 127
     * @param keyVer версия Mifare-ключа в SAM-модуле от 0 до 255
     * @param uid уникальный номер карты
     * @return успех смены ключей
     */
    public boolean writeKey(byte lc, byte keyNo, byte keyVer, byte[] uid) {
        return this.writeKeySam(lc, keyNo, keyVer, uid).isOk();
    }

}
