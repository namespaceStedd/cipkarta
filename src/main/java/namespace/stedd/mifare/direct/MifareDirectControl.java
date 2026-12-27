package namespace.stedd.mifare.direct;

import namespace.stedd.data.type.ExoCollection;
import namespace.stedd.data.type.ExoNumber;
import namespace.stedd.mifare.CmdSystem;
import namespace.stedd.mifare.MifareReader;

import static namespace.stedd.mifare.direct.MifareDirectCommand.*;

/**
 * Обмен данными по непосредственному обмену данными с картой.
 * @author Namespace Stedd
 */
public class MifareDirectControl extends CmdSystem {

    /**
     * Создание центра обмена данными по непосредственному обмену данными с картой.
     * @author Namespace Stedd
     * @param reader считыватель Mifare.
     */
    public MifareDirectControl(MifareReader reader) {
        super(reader);
    }

    /**
     * Непосредственный обмен с картой.
     * @author Namespace Stedd
     * @param txData передаваемые в карту данные
     * @param timeout тайм-аут операции, в миллисекундах
     */
    public byte[] directIOCard(byte[] txData, int timeout) {
        // Перевод тайм-аута с учётом единицы измерения = 128 / 13.56 МГц = около 9.439528 мкс
        timeout = (int) (timeout * (1000 / (128 / 13.56)));
        return this.getDynamicDataOnly(DirectIOCard, ExoCollection.mergeArrays(
                ExoNumber.toByteArray((short) txData.length),
                txData,
                ExoNumber.toByteArray(timeout)
        ));
    }

}
