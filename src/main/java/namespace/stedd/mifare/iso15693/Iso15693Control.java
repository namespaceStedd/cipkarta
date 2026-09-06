package namespace.stedd.mifare.iso15693;

import namespace.stedd.data.type.ExoByte;
import namespace.stedd.data.type.ExoCollection;
import namespace.stedd.mifare.CmdSystem;
import namespace.stedd.mifare.MifareReader;

import static namespace.stedd.mifare.iso15693.Iso15693Command.*;

/**
 * Управление метками стандарта ISO 15693.
 * @author Namespace Stedd
 */
public class Iso15693Control extends CmdSystem {

    /**
     * Создание центра управления метками стандарта ISO 15693.
     * @author Namespace Stedd
     * @param reader считыватель Mifare
     */
    public Iso15693Control(MifareReader reader) {
        super(reader);
    }


    /**
     * Инвентаризация меток 15693.
     * @author Namespace Stedd
     * @param afi идентификатор семейства приложений
     * @return массив информаций о метках стандарта ISO 15693
     */
    public MarkInfo[] findAllTags15693(byte afi) {
        // Зарезервированные байты (установить в 0x0000)
        byte[] rfu = { 0x00, 0x00 };
        byte[] data = this.getDynamicDataOnly(FindAllTags15693, ExoByte.mergeByteArrays(rfu, afi));
        return MarkInfo.fromByteArray(data);
    }

    /**
     * Единичная инвентаризация меток.
     * @author Namespace Stedd
     * @param flags флаги запроса (см. ISO 15693-3 п.7.3)
     * @param afi идентификатор семейства приложений
     * @param maskVal массив байтов, содержащий маску
     * @return массив информаций о метках стандарта ISO 15693
     */
    public MarkInfo[] inventory15693(byte flags, byte afi, byte[] maskVal) {
        // Код команды Inventory (всегда равен 0x01)
        byte inventory = 0x01;
        // Количество битов маски
        byte maskLen = (byte) ExoByte.significantBitsCount(maskVal);
        byte[] data = this.getDynamicDataOnly(Inventory15693, ExoByte.mergeByteArrays(
                new byte[] { flags, inventory, afi, maskLen },
                maskVal
        ));
        return MarkInfo.fromByteArray(data);
    }

    /**
     * Перевод метки 15693 в состояние QUIET.
     * @author Namespace Stedd
     * @param flags флаги запроса (см. ISO 15693-3 п.7.3)
     * @param uid массив байтов, содержащий уникальный идентификатор метки
     * @return успех перевода
     */
    public boolean stayQuiet15693(byte flags, byte[] uid) {
        return this.applied(StayQuiet15693, ExoByte.mergeByteArrays(
                new byte[] { flags },
                ExoCollection.leadToLength(8, uid)
        ));
    }

}
